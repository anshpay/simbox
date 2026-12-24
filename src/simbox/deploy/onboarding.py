"""Clean-room BYO onboarding, SSRF-hardened URL fetch, and single-flight job orchestration."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import http.client
import ipaddress
import logging
import os
import re
import secrets
import shutil
import socket
import ssl
import stat
import tempfile
import threading
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, BinaryIO

from simbox.core.net import MAX_REDIRECTS, USER_AGENT, read_bounded_stream
from simbox.deploy.models import (
    DeployConfig,
    HostCapabilityReport,
    validate_preset_slug,
    validate_xcode_upload_filename,
    validate_xcode_url_syntax,
)
from simbox.deploy.probe import (
    can_check_nonroot_darling,
    probe_host_capabilities,
    refresh_host_resources,
)
from simbox.errors import DiskSpaceError, EngineInstallError, HostCheckError, SimboxError
from simbox.native.client import NativeSimulatorClient
from simbox.native.installer import get_x86sim_status, install_x86sim
from simbox.native.models import (
    validate_build_id,
    validate_device_name,
    validate_gpu_selector,
)
from simbox.native.xcode import setup_x86sim_xcode_parts
from simbox.paths import SimboxPaths
from simbox.turbo.client import NativeTurboClient

logger = logging.getLogger("simbox.deploy")

_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_CONTENT_DISPOSITION_FILENAME_RE = re.compile(
    r'filename\*?=(?:UTF-8\'\')?"?([^";\r\n]+)"?',
    re.IGNORECASE,
)
_MIN_HEADROOM_BYTES = 1024 * 1024 * 1024  # 1 GiB disk headroom guard for BYO archive staging
_DISK_RECHECK_INTERVAL_BYTES = 16 * 1024 * 1024  # Re-verify free space every 16 MiB on streams
_MAX_CONTENT_LENGTH_DIGITS = 16
_DEFAULT_DOWNLOAD_TIMEOUT = 1800.0
_CONNECT_TIMEOUT = 20.0
_SOCKET_READ_TIMEOUT = 60.0
_NATIVE_STATE_CACHE_TTL = 2.5
_STAGE_LOCK_NAME = ".simbox-stage.lock"
_STAGE_ROOT_LOCK_NAME = ".simbox-stage-root.lock"
_STAGE_ROOT_LOCK_TIMEOUT = 5.0
_STAGE_CLEANUP_LOCK_TIMEOUT = 2.0
_STAGE_LOCK_POLL_SECONDS = 0.02
_STAGE_PREFIXES = ("xcode-upload-", "xcode-url-", "xcode-boot-")


def _acquire_stage_root_lock(
    tmp_root: Path,
    *,
    timeout: float = _STAGE_ROOT_LOCK_TIMEOUT,
    stop_event: threading.Event | None = None,
) -> int:
    """Acquire exclusive advisory root lock using bounded non-blocking retries + shutdown check."""
    tmp_root.mkdir(parents=True, exist_ok=True)
    lock_path = tmp_root / _STAGE_ROOT_LOCK_NAME
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(lock_path, flags, 0o600)
    deadline = time.monotonic() + max(0.0, timeout)
    try:
        while True:
            if stop_event is not None and stop_event.is_set():
                raise HostCheckError("Staging cancelled during server shutdown")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except BlockingIOError:
                pass
            except OSError as exc:
                if exc.errno not in {errno.EAGAIN, errno.EWOULDBLOCK}:
                    raise
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"Timed out waiting for staging root lock at {lock_path}")
            if stop_event is not None:
                if stop_event.wait(timeout=min(_STAGE_LOCK_POLL_SECONDS, rem)):
                    raise HostCheckError("Staging cancelled during server shutdown")
            else:
                time.sleep(min(_STAGE_LOCK_POLL_SECONDS, rem))
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise


def acquire_stage_lock(stage_dir: Path) -> int:
    """Create and exclusively flock ``.simbox-stage.lock`` inside a staging directory."""
    lock_path = stage_dir / _STAGE_LOCK_NAME
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(lock_path, flags, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    return fd


def create_locked_stage_dir(
    tmp_root: Path,
    prefix: str,
    *,
    timeout: float = _STAGE_ROOT_LOCK_TIMEOUT,
    stop_event: threading.Event | None = None,
) -> tuple[Path, int]:
    """Create a staging directory and acquire its stage lock atomically under the root lock."""
    try:
        root_lock_fd = _acquire_stage_root_lock(
            tmp_root,
            timeout=timeout,
            stop_event=stop_event,
        )
    except TimeoutError as exc:
        raise HostCheckError(
            f"Staging directory lock busy at {tmp_root}",
            hint="Retry once concurrent startup cleanup finishes.",
        ) from exc
    stage_dir: Path | None = None
    try:
        stage_dir = Path(tempfile.mkdtemp(prefix=prefix, dir=tmp_root))
        stage_lock_fd = acquire_stage_lock(stage_dir)
        return stage_dir, stage_lock_fd
    except BaseException:
        if stage_dir is not None:
            with contextlib.suppress(OSError):
                shutil.rmtree(stage_dir)
        raise
    finally:
        release_stage_lock(root_lock_fd)


def release_stage_lock(fd: int | None) -> None:
    if fd is None or fd < 0:
        return
    with contextlib.suppress(OSError):
        fcntl.flock(fd, fcntl.LOCK_UN)
    with contextlib.suppress(OSError):
        os.close(fd)


def cleanup_abandoned_staging_dirs(
    paths: SimboxPaths,
    *,
    timeout: float = _STAGE_CLEANUP_LOCK_TIMEOUT,
) -> int:
    """Reclaim abandoned BYO staging dirs under ``SIMBOX_HOME/tmp`` not locked by a live process."""
    tmp_root = paths.home / "tmp"
    if not tmp_root.is_dir():
        return 0
    try:
        root_lock_fd = _acquire_stage_root_lock(tmp_root, timeout=timeout)
    except (OSError, TimeoutError):
        # Defer cleanup rather than blocking startup or deleting without the root lock.
        return 0

    claimed: list[tuple[Path, int]] = []
    try:
        try:
            entries = list(tmp_root.iterdir())
        except OSError:
            return 0
        for entry in entries:
            if not entry.name.startswith(_STAGE_PREFIXES):
                continue
            try:
                st = os.lstat(entry)
            except OSError:
                continue
            if not stat.S_ISDIR(st.st_mode):
                continue
            lock_path = entry / _STAGE_LOCK_NAME
            fd = -1
            try:
                fd = os.open(
                    lock_path,
                    os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
                    0o600,
                )
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                # Held by a live process (EWOULDBLOCK) or unreadable/symlink -> leave untouched.
                if fd != -1:
                    with contextlib.suppress(OSError):
                        os.close(fd)
                continue
            claimed.append((entry, fd))
    except BaseException:
        for _entry, fd in claimed:
            release_stage_lock(fd)
        raise
    finally:
        # Release the root lock BEFORE recursive rmtree so slow disk I/O never stalls creators.
        release_stage_lock(root_lock_fd)

    removed = 0
    for entry, fd in claimed:
        try:
            shutil.rmtree(entry, ignore_errors=True)
            if not os.path.lexists(entry):
                removed += 1
        finally:
            release_stage_lock(fd)
    return removed


def ensure_runtime_dirs(paths: SimboxPaths) -> None:
    """Ensure persistent volume directories exist even on fresh empty ``/data`` mounts."""
    dirs_to_create: list[Path] = [
        paths.home,
        paths.home / "imports",
        paths.home / "tmp",
    ]
    for env_key in (
        "XDG_DATA_HOME",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "X86SIM_DATA",
        "X86SIM_DEVICEMODELS",
        "__GL_SHADER_DISK_CACHE_PATH",
    ):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            dirs_to_create.append(Path(raw))

    for directory in dirs_to_create:
        with contextlib.suppress(OSError):
            directory.mkdir(parents=True, exist_ok=True)


def _is_public_global_ip(raw_ip: str) -> bool:
    """Return True strictly for globally routable unicast IP addresses (blocks SSRF targets)."""
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


def validate_public_https_url(url: str) -> tuple[urllib.parse.SplitResult, str, int, list[str]]:
    """Validate an HTTPS URL and resolve only globally routable public IPs.

    Returns ``(parsed, hostname, port, pinned_ips)``.
    Raises ``HostCheckError`` on non-HTTPS schemes, embedded userinfo, control characters,
    DNS failures, or any private/loopback/link-local/metadata IP address.
    """
    parsed, hostname, port = validate_xcode_url_syntax(url)

    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise HostCheckError(f"Failed to resolve hostname {hostname!r}: {exc}") from exc

    pinned_ips: list[str] = []
    seen: set[str] = set()
    for _family, _socktype, _proto, _canonname, sockaddr in infos:
        ip_str = str(sockaddr[0])
        if not _is_public_global_ip(ip_str):
            raise HostCheckError(
                f"Refusing URL resolving to non-public IP address ({hostname!r})",
                hint="Only globally routable public HTTPS hosts are allowed.",
            )
        if ip_str not in seen:
            seen.add(ip_str)
            pinned_ips.append(ip_str)

    if not pinned_ips:
        raise HostCheckError(f"Hostname {hostname!r} resolved to no usable IP addresses")
    return parsed, hostname, port, pinned_ips


class _PinnedHttpsConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting strictly to a pre-validated IP with SNI/cert verification."""

    def __init__(
        self,
        *,
        connect_ip: str,
        server_hostname: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(server_hostname, port=port, timeout=timeout, context=context)
        self._connect_ip = connect_ip
        self._server_hostname = server_hostname
        self._ssl_ctx = context

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._connect_ip, self.port), self.timeout)
        try:
            self.sock = self._ssl_ctx.wrap_socket(
                raw_sock,
                server_hostname=self._server_hostname,
            )
        except BaseException:
            with contextlib.suppress(OSError):
                raw_sock.close()
            raise


def _infer_xcode_suffix(url_path: str, content_disposition: str | None) -> str:
    """Infer ``.pkg`` or ``.xip`` from Content-Disposition or URL path."""
    if content_disposition:
        match = _CONTENT_DISPOSITION_FILENAME_RE.search(content_disposition)
        if match:
            candidate = match.group(1).strip()
            with contextlib.suppress(HostCheckError):
                return validate_xcode_upload_filename(candidate)
    basename = url_path.rsplit("/", 1)[-1].strip()
    if basename:
        with contextlib.suppress(HostCheckError):
            return validate_xcode_upload_filename(basename)
    raise HostCheckError(
        "Could not determine whether URL points to a .pkg or .xip archive",
        hint="Use a URL whose path or Content-Disposition ends with .pkg or .xip.",
    )


def _format_host_header(hostname: str, port: int) -> str:
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    return host_part if port == 443 else f"{host_part}:{port}"


def _parse_response_content_length(resp: http.client.HTTPResponse, hostname: str) -> int | None:
    """Safely parse Content-Length across all response headers without int-overflow risk."""
    if resp.headers.get_all("Transfer-Encoding"):
        return None
    raw_values = resp.headers.get_all("Content-Length") or []
    if not raw_values:
        return None
    parsed_values: set[int] = set()
    for raw in raw_values:
        for part in raw.split(","):
            token = part.strip(" \t")
            if not token or not token.isascii() or not token.isdigit():
                raise HostCheckError(f"Invalid Content-Length header received from {hostname!r}")
            normalized = token.lstrip("0") or "0"
            if len(normalized) > _MAX_CONTENT_LENGTH_DIGITS:
                raise HostCheckError(f"Oversized Content-Length header received from {hostname!r}")
            parsed_values.add(int(normalized))
    if len(parsed_values) > 1:
        raise HostCheckError(f"Conflicting Content-Length headers received from {hostname!r}")
    return next(iter(parsed_values))


class _DiskGuardedSink:
    """BinaryIO wrapper enforcing disk-space headroom and shutdown cancellation on streams."""

    def __init__(
        self,
        inner: BinaryIO,
        directory: Path,
        headroom_bytes: int,
        *,
        stop_event: threading.Event | None = None,
    ) -> None:
        self._inner = inner
        self._dir = directory
        self._headroom = headroom_bytes
        self._stop_event = stop_event
        self.written = 0
        self._since_check = 0

    def write(self, data: bytes | bytearray | memoryview) -> int:
        if self._stop_event is not None and self._stop_event.is_set():
            raise HostCheckError("BYO download cancelled during server shutdown")
        n = self._inner.write(data)
        self.written += n
        self._since_check += n
        if self._since_check >= _DISK_RECHECK_INTERVAL_BYTES:
            self._since_check = 0
            try:
                free_bytes = shutil.disk_usage(self._dir).free
            except OSError:
                free_bytes = None
            if free_bytes is not None and free_bytes < self._headroom:
                raise DiskSpaceError(
                    f"Low disk space at {self._dir} during BYO download "
                    f"(< {self._headroom // (1024**2)} MiB headroom remaining)"
                )
        return n

    def flush(self) -> None:
        self._inner.flush()


def _check_disk_headroom(dest_dir: Path, required_bytes: int) -> None:
    try:
        free_bytes = shutil.disk_usage(dest_dir).free
    except OSError:
        return
    if free_bytes < required_bytes:
        need_mib = (required_bytes + (1024**2) - 1) // (1024**2)
        raise DiskSpaceError(
            f"Insufficient free disk space at {dest_dir} for BYO archive (need ~{need_mib} MiB)"
        )


def download_user_xcode_url(
    url: str,
    dest_dir: Path,
    *,
    max_bytes: int,
    timeout: float = _DEFAULT_DOWNLOAD_TIMEOUT,
    stop_event: threading.Event | None = None,
    on_socket_open: Callable[[socket.socket], None] | None = None,
    on_socket_close: Callable[[socket.socket], None] | None = None,
) -> Path:
    """Download a user-supplied private HTTPS Xcode archive with SSRF and DNS-rebinding guards."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout
    ssl_ctx = ssl.create_default_context()
    current_url = url.strip()

    for hop in range(MAX_REDIRECTS + 1):
        if stop_event is not None and stop_event.is_set():
            raise HostCheckError("BYO download cancelled during server shutdown")
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise HostCheckError("BYO Xcode download exceeded wall-clock deadline")

        parsed, hostname, port, pinned_ips = validate_public_https_url(current_url)
        req_target = parsed.path or "/"
        if parsed.query:
            req_target = f"{req_target}?{parsed.query}"

        conn: _PinnedHttpsConnection | None = None
        last_conn_err: OSError | None = None
        for ip_addr in pinned_ips:
            if stop_event is not None and stop_event.is_set():
                raise HostCheckError("BYO download cancelled during server shutdown")
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise HostCheckError("BYO Xcode download exceeded wall-clock deadline")
            attempt_timeout = min(_CONNECT_TIMEOUT, rem)
            candidate = _PinnedHttpsConnection(
                connect_ip=ip_addr,
                server_hostname=hostname,
                port=port,
                timeout=attempt_timeout,
                context=ssl_ctx,
            )
            try:
                candidate.connect()
                conn = candidate
                break
            except OSError as exc:
                last_conn_err = exc
                with contextlib.suppress(Exception):
                    candidate.close()

        if conn is None:
            raise HostCheckError(f"Failed to connect to {hostname!r}: {last_conn_err}")

        tracked_sock: socket.socket | None = None
        pin_fp: Any = None
        try:
            tracked_sock = conn.sock
            if tracked_sock is not None and on_socket_open is not None:
                if isinstance(tracked_sock, socket.socket):
                    # Pin _io_refs >= 1 so http.client cannot close FD before on_socket_close.
                    pin_fp = tracked_sock.makefile("rb")
                on_socket_open(tracked_sock)
            if stop_event is not None and stop_event.is_set():
                raise HostCheckError("BYO download cancelled during server shutdown")
            if conn.sock is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise HostCheckError("BYO Xcode download exceeded wall-clock deadline")
                read_timeout = min(_SOCKET_READ_TIMEOUT, rem)
                conn.sock.settimeout(read_timeout)
            conn.request(
                "GET",
                req_target,
                headers={
                    "Host": _format_host_header(hostname, port),
                    "User-Agent": USER_AGENT,
                    "Accept": "*/*",
                },
            )
            resp = conn.getresponse()

            if resp.status in _REDIRECT_STATUSES:
                location = resp.getheader("Location")
                resp.read(0)
                if not location:
                    raise HostCheckError(
                        f"Redirect HTTP {resp.status} from {hostname!r} missing Location header"
                    )
                if hop >= MAX_REDIRECTS:
                    raise HostCheckError(f"Too many HTTP redirects (>{MAX_REDIRECTS})")
                current_url = urllib.parse.urljoin(current_url, location.strip())
                continue

            if resp.status != 200:
                raise HostCheckError(
                    f"Download failed with HTTP {resp.status} from {hostname!r}",
                    hint="Ensure your private pre-signed URL is still valid and readable.",
                )

            suffix = _infer_xcode_suffix(parsed.path, resp.getheader("Content-Disposition"))
            expected_bytes = _parse_response_content_length(resp, hostname)
            if expected_bytes is not None:
                if expected_bytes == 0:
                    raise HostCheckError(f"Download from {hostname!r} declared 0 bytes")
                if expected_bytes > max_bytes:
                    raise HostCheckError(
                        f"Archive size ({expected_bytes} bytes) exceeds configured limit "
                        f"({max_bytes} bytes)",
                        hint="Increase SIMBOX_MAX_UPLOAD_MB if uploading a full Xcode.xip.",
                    )
                _check_disk_headroom(dest_dir, expected_bytes + _MIN_HEADROOM_BYTES)
            else:
                # Chunked or unknown length: require at least _MIN_HEADROOM_BYTES upfront
                # and re-check periodically during streaming.
                _check_disk_headroom(dest_dir, _MIN_HEADROOM_BYTES)

            dest_path = dest_dir / f"xcode-import-{secrets.token_hex(6)}{suffix}"
            fd = os.open(dest_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            success = False
            try:
                with os.fdopen(fd, "wb") as raw_sink:
                    fd = -1
                    guarded = _DiskGuardedSink(
                        raw_sink,
                        dest_dir,
                        _MIN_HEADROOM_BYTES,
                        stop_event=stop_event,
                    )
                    read_bounded_stream(
                        resp,
                        max_bytes=max_bytes,
                        deadline=deadline,
                        url=f"https://{hostname}{parsed.path}",
                        sink=guarded,  # type: ignore[arg-type]
                    )
                    if guarded.written <= 0:
                        raise HostCheckError(f"Downloaded BYO archive from {hostname!r} is empty")
                    raw_sink.flush()
                    os.fsync(raw_sink.fileno())
                success = True
                return dest_path
            finally:
                if fd != -1:
                    with contextlib.suppress(OSError):
                        os.close(fd)
                if not success:
                    with contextlib.suppress(OSError):
                        dest_path.unlink(missing_ok=True)
        except (http.client.HTTPException, OSError, TimeoutError, ValueError, OverflowError) as exc:
            if isinstance(exc, SimboxError):
                raise
            raise HostCheckError(f"BYO Xcode download failed from {hostname!r}: {exc}") from exc
        except EngineInstallError as exc:
            raise HostCheckError(exc.message, hint=exc.hint) from exc
        finally:
            try:
                if tracked_sock is not None and on_socket_close is not None:
                    on_socket_close(tracked_sock)
            finally:
                if pin_fp is not None:
                    with contextlib.suppress(Exception):
                        pin_fp.close()
                with contextlib.suppress(Exception):
                    conn.close()

    raise HostCheckError(f"Too many HTTP redirects (>{MAX_REDIRECTS})")


def check_tcp_loopback_open(port: int, *, timeout: float = 0.25) -> bool:
    """Return True if ``127.0.0.1:<port>`` accepts a TCP connection."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        return sock.connect_ex(("127.0.0.1", port)) == 0
    except OSError:
        return False
    finally:
        with contextlib.suppress(OSError):
            sock.close()


@dataclass
class OnboardingJob:
    """State record for a background onboarding or provisioning action."""

    job_id: str
    kind: str
    status: str  # "running" | "succeeded" | "failed"
    started_at: float
    finished_at: float | None = None
    message: str = ""
    error: str | None = None
    hint: str | None = None
    result: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "kind": self.kind,
            "status": self.status,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "message": self.message,
            "error": self.error,
            "hint": self.hint,
            "result": dict(self.result),
        }


class OnboardingManager:
    """Coordinates clean-room engine installation, BYO Xcode setup, runtimes, and device boot."""

    def __init__(
        self,
        paths: SimboxPaths,
        config: DeployConfig,
        *,
        capabilities: HostCapabilityReport | None = None,
    ) -> None:
        self.paths = paths
        self.config = config
        self._lock = threading.Lock()
        self._capabilities = capabilities or probe_host_capabilities(paths)
        self._active_job: OnboardingJob | None = None
        self._last_job: OnboardingJob | None = None
        self._upload_reserved = False
        self._worker_threads: list[threading.Thread] = []
        self._active_transfer_sockets: set[socket.socket] = set()
        self._probe_lock = threading.Lock()
        self._native_cache: tuple[float, dict[str, Any]] | None = None
        self._native_cache_gen: int = 0
        self.stop_event = threading.Event()
        self.state_event = threading.Event()

    @staticmethod
    def _shutdown_transfer_socket_locked(sock: socket.socket) -> None:
        # Use base socket.socket.shutdown() on SSLSocket so we never mutate sock._sslobj = None
        # concurrently with the worker thread's SSLSocket.read()/write().
        with contextlib.suppress(OSError):
            if isinstance(sock, ssl.SSLSocket):
                socket.socket.shutdown(sock, socket.SHUT_RDWR)
            else:
                sock.shutdown(socket.SHUT_RDWR)

    def _register_transfer_socket(self, sock: socket.socket) -> None:
        with self._lock:
            if self.stop_event.is_set():
                # Shutdown in progress: unblock while holding lock; owner still closes FD.
                self._shutdown_transfer_socket_locked(sock)
            else:
                self._active_transfer_sockets.add(sock)

    def _unregister_transfer_socket(self, sock: socket.socket) -> None:
        with self._lock:
            self._active_transfer_sockets.discard(sock)

    def request_shutdown(self) -> None:
        """Signal in-flight BYO transfers to abort immediately and run their staging cleanup."""
        with self._lock:
            self.stop_event.set()
            self.state_event.set()
            for sock in list(self._active_transfer_sockets):
                self._shutdown_transfer_socket_locked(sock)

    def wait_for_shutdown(self, *, timeout: float = 5.0) -> None:
        """Give active background onboarding/staging threads a bounded window to clean up."""
        deadline = time.monotonic() + max(0.0, timeout)
        with self._lock:
            self.stop_event.set()
            self.state_event.set()
            threads = list(self._worker_threads)
        for thread in threads:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            thread.join(timeout=rem)

    @property
    def capabilities(self) -> HostCapabilityReport:
        with self._lock:
            return self._capabilities

    def refresh_capabilities(self) -> HostCapabilityReport:
        refreshed = probe_host_capabilities(self.paths)
        with self._lock:
            self._capabilities = refreshed
            self._invalidate_native_cache_locked()
            self.state_event.set()
        return refreshed

    def _invalidate_native_cache_locked(self) -> None:
        self._native_cache = None
        self._native_cache_gen += 1

    def invalidate_state_cache(self) -> None:
        with self._lock:
            self._invalidate_native_cache_locked()
            self.state_event.set()

    def reserve_upload_slot(self) -> None:
        """Reserve single-flight execution slot BEFORE streaming upload bytes to disk."""
        with self._lock:
            if self.stop_event.is_set():
                raise HostCheckError(
                    "Simbox is shutting down",
                    hint="Retry after the gateway restarts.",
                )
            if self._upload_reserved:
                raise HostCheckError(
                    "Another Xcode upload is already running",
                    hint="Wait for the current upload to complete before starting another.",
                )
            if self._active_job is not None and self._active_job.status == "running":
                raise HostCheckError(
                    f"Another job is already running: {self._active_job.kind}",
                    hint="Wait for the current task to finish before uploading.",
                )
            self._upload_reserved = True

    def release_upload_slot(self) -> None:
        with self._lock:
            self._upload_reserved = False

    def _imports_dir(self) -> Path:
        return self.paths.home / "imports"

    def list_local_imports(self) -> list[str]:
        """List regular ``.pkg`` / ``.xip`` files under ``SIMBOX_HOME/imports``."""
        imp_dir = self._imports_dir()
        if not imp_dir.is_dir():
            return []
        found: list[str] = []
        try:
            for entry in sorted(imp_dir.iterdir(), key=lambda p: p.name):
                try:
                    st = os.lstat(entry)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                lower = entry.name.lower()
                if lower.endswith((".pkg", ".xip")):
                    found.append(entry.name)
        except OSError:
            return []
        return found

    def _native_env(self) -> dict[str, str]:
        if not self.capabilities.fuse_available:
            return {"APPIMAGE_EXTRACT_AND_RUN": "1"}
        return {}

    def _probe_native_state(self) -> dict[str, Any]:
        # A cold AppImage extraction can outlast several console polling intervals.
        with self._probe_lock:
            return self._read_native_state()

    def _read_native_state(self) -> dict[str, Any]:
        # Setup can finish during a slow engine check or a cached loopback refresh.
        for _ in range(2):
            with self._lock:
                cached = self._native_cache
                generation = self._native_cache_gen
            cache_hit = (
                cached is not None and time.monotonic() - cached[0] < _NATIVE_STATE_CACHE_TTL
            )
            if cached is not None and cache_hit:
                state = dict(cached[1])
                state["upstream_running"] = check_tcp_loopback_open(self.config.upstream_port)
            else:
                state = self._collect_native_state()

            with self._lock:
                if generation != self._native_cache_gen:
                    continue
                if not cache_hit:
                    self._native_cache = (time.monotonic(), dict(state))
                return state

        # Repeated changes leave no reliable boot decision. Let the next poll try again.
        state["readiness_error"] = "Setup changed during readiness checks. Retry shortly."
        state["native_ready"] = state["can_boot_now"] = False
        return state

    def _collect_native_state(self) -> dict[str, Any]:
        status = get_x86sim_status(self.paths)
        state: dict[str, Any] = {
            "engine_installed": status.installed,
            "engine_tag": status.tag,
            "engine_source": status.source,
            "native_ready": False,
            "xcode_parts_ready": False,
            "runtimes_ready": False,
            "missing_assets": [],
            "runtimes": [],
            "devices": [],
            "can_boot_now": False,
            "boot_blockers": [],
            "upstream_running": check_tcp_loopback_open(self.config.upstream_port),
        }
        if not status.installed:
            return state

        client = NativeSimulatorClient(paths=self.paths, env_overrides=self._native_env())
        nonroot_candidate = can_check_nonroot_darling(self.capabilities)
        try:
            readiness = client.status(timeout=45.0 if nonroot_candidate else 15.0)
            if nonroot_candidate:
                state["namespace_free_darling"] = readiness.namespace_free_darling
                state["host_capable"] = readiness.host_capable
                state["host_failures"] = [
                    check.name
                    for check in readiness.checks
                    if check.level == "fail" and check.name not in readiness.missing_assets
                ]
            state["native_ready"] = readiness.ready
            state["missing_assets"] = list(readiness.missing_assets)
            state["xcode_parts_ready"] = any(
                c.name == "Apple's simulator parts" and c.level == "ok" for c in readiness.checks
            )
            state["runtimes_ready"] = any(
                (c.name == "Runtimes" or c.name.startswith("Runtime ")) and c.level == "ok"
                for c in readiness.checks
            )
            state["can_boot_now"] = readiness.can_boot_now
            state["boot_blockers"] = list(readiness.boot_blockers)
        except SimboxError as exc:
            state["readiness_error"] = exc.message

        if not nonroot_candidate or (
            state.get("namespace_free_darling") and state.get("host_capable")
        ):
            with contextlib.suppress(SimboxError):
                state["runtimes"] = [
                    rt.to_dict() for rt in client.list_runtimes("all", timeout=15.0)
                ]
            with contextlib.suppress(SimboxError):
                state["devices"] = [dev.to_dict() for dev in client.list_devices(timeout=15.0)]

        return state

    def _effective_capabilities(self, state: dict[str, Any]) -> HostCapabilityReport:
        caps = self.capabilities
        if not can_check_nonroot_darling(caps) or not state["engine_installed"]:
            return caps
        if state.get("readiness_error"):
            return replace(caps, mode_reason=f"x86sim check failed: {state['readiness_error']}")
        if state.get("namespace_free_darling") is not True:
            return replace(caps, mode_reason="x86sim did not confirm Darling nonroot mode.")
        if state.get("host_capable") is not True:
            failures = ", ".join(state.get("host_failures", []))
            return replace(
                caps, mode_reason=f"Darling nonroot mode detected. Host checks failed: {failures}."
            )
        return replace(
            caps,
            mode="native",
            mode_reason=(
                "x86sim confirmed Darling nonroot mode. Each device copies its "
                "system files. Boot is unverified."
            ),
        )

    def _require_simulator_host(self, *, boot: bool = False) -> HostCapabilityReport:
        caps = self.capabilities
        if can_check_nonroot_darling(caps):
            state = self._probe_native_state()
            caps = self._effective_capabilities(state)
            if (
                caps.mode == "native"
                and boot
                and not (state["native_ready"] and state["can_boot_now"])
            ):
                raise HostCheckError(
                    "Simulator boot checks have not passed",
                    hint="Check simulator setup and resource limits.",
                )
        if caps.mode not in {"native", "full"}:
            raise HostCheckError(
                "Local simulators are unavailable in dev-only mode", hint=caps.mode_reason
            )

        return caps

    def snapshot_state(self) -> dict[str, Any]:
        """Return a JSON-serializable snapshot of capabilities, onboarding, and job state."""
        # Capture jobs first so completion can never be paired with readiness
        # measured before that job finished. Retry once across a transition.
        for _ in range(2):
            with self._lock:
                generation = self._native_cache_gen
                active = self._active_job.to_dict() if self._active_job is not None else None
                last = self._last_job.to_dict() if self._last_job is not None else None
                upload_in_progress = self._upload_reserved
            native_state = self._probe_native_state()
            caps = self._effective_capabilities(native_state)
            with self._lock:
                if generation == self._native_cache_gen or native_state.get("readiness_error"):
                    break
        caps = refresh_host_resources(self.paths, caps)
        if caps.mode == "dev-only":
            simulator = "unavailable"
        elif active or upload_in_progress:
            simulator = "busy"
        elif not native_state["engine_installed"]:
            simulator = "install-engine"
        elif native_state.get("readiness_error"):
            simulator = "check-failed"
        elif not native_state["native_ready"]:
            simulator = "setup-required"
        elif not native_state["can_boot_now"]:
            simulator = "boot-blocked"
        else:
            simulator = "ready"
        return {
            "ok": True,
            "simulator": simulator,
            "feedback_report": {**caps.feedback_report(), "simulator": simulator},
            "capabilities": caps.to_dict(),
            "config": self.config.to_safe_dict(),
            "onboarding": native_state,
            "imports_detected": self.list_local_imports(),
            "upload_in_progress": upload_in_progress,
            "active_job": active,
            "last_job": last,
            "clean_room_notice": (
                "Clean-room deployment: zero Apple binaries are bundled or mirrored in this "
                "image. Simulator runtimes are fetched directly from Apple's public CDN onto "
                "your volume; Xcode simulator parts are supplied directly by you."
            ),
        }

    def start_job(
        self,
        kind: str,
        message: str,
        fn: Callable[[], dict[str, Any]],
        *,
        consume_upload_slot: bool = False,
    ) -> dict[str, Any]:
        """Start a single-flight background job and return an immutable job dict snapshot."""
        job = OnboardingJob(
            job_id=secrets.token_hex(8),
            kind=kind,
            status="running",
            started_at=time.time(),
            message=message,
        )

        def _runner() -> None:
            try:
                result = fn()
            except SimboxError as exc:
                logger.warning("Deploy job %s (%s) failed: %s", job.kind, job.job_id, exc.message)
                with self._lock:
                    job.status = "failed"
                    job.finished_at = time.time()
                    job.error = exc.message
                    job.hint = exc.hint
                    self._last_job = job
                    self._active_job = None
                    self._invalidate_native_cache_locked()
                    self.state_event.set()
            except Exception as exc:  # pragma: no cover - defensive fallback
                logger.exception("Unexpected error in deploy job %s", job.kind)
                with self._lock:
                    job.status = "failed"
                    job.finished_at = time.time()
                    job.error = str(exc)
                    self._last_job = job
                    self._active_job = None
                    self._invalidate_native_cache_locked()
                    self.state_event.set()
            else:
                with self._lock:
                    job.status = "succeeded"
                    job.finished_at = time.time()
                    job.result = result
                    self._last_job = job
                    self._active_job = None
                    self._invalidate_native_cache_locked()
                    self.state_event.set()

        thread = threading.Thread(target=_runner, name=f"simbox-job-{kind}", daemon=True)
        with self._lock:
            if self.stop_event.is_set():
                raise HostCheckError(
                    "Simbox is shutting down",
                    hint="Retry after the gateway restarts.",
                )
            if not consume_upload_slot and self._upload_reserved:
                raise HostCheckError(
                    "Another Xcode upload is already running",
                    hint="Wait for the current upload to complete before starting another task.",
                )
            if self._active_job is not None and self._active_job.status == "running":
                raise HostCheckError(
                    f"Another job is already running: {self._active_job.kind}",
                    hint="Wait for the current task to finish before starting another.",
                )
            self._active_job = job
            self._invalidate_native_cache_locked()
            try:
                thread.start()
            except BaseException:
                if self._active_job is job:
                    self._active_job = None
                raise
            if consume_upload_slot:
                self._upload_reserved = False
            self._worker_threads = [t for t in self._worker_threads if t.is_alive()]
            self._worker_threads.append(thread)
            return job.to_dict()

    def _startup_capabilities(self) -> HostCapabilityReport:
        caps = self.capabilities
        if can_check_nonroot_darling(caps):
            return self._effective_capabilities(self._probe_native_state())
        return caps

    def _ensure_upstream_serve(self, caps: HostCapabilityReport | None = None) -> bool:
        """Start ``x86sim serve`` bound strictly to loopback if not already listening."""
        if (caps or self._startup_capabilities()).mode not in {"full", "native"}:
            return False
        if check_tcp_loopback_open(self.config.upstream_port):
            return True
        status = get_x86sim_status(self.paths)
        if not status.installed:
            return False
        turbo = NativeTurboClient(paths=self.paths, env_overrides=self._native_env())
        turbo.serve_start(
            background=True,
            listen=f"127.0.0.1:{self.config.upstream_port}",
            timeout=30.0,
        )
        return True

    def trigger_install_engine(self) -> dict[str, Any]:
        def _work() -> dict[str, Any]:
            result = install_x86sim(paths=self.paths)
            return result.to_dict()

        return self.start_job(
            "install-engine",
            "Installing SHA-256-verified x86sim engine into persistent data directory",
            _work,
        )

    def trigger_fetch_runtime(self, build_id: str) -> dict[str, Any]:
        self._require_simulator_host()
        clean_build = validate_build_id(build_id)

        def _work() -> dict[str, Any]:
            client = NativeSimulatorClient(paths=self.paths, env_overrides=self._native_env())
            runtime_path = client.fetch_runtime(clean_build)
            return {"build_id": clean_build, "runtime_dir": str(runtime_path)}

        return self.start_job(
            "fetch-runtime",
            f"Fetching Apple Simulator runtime {clean_build} directly from Apple CDN",
            _work,
        )

    def trigger_setup_xcode_url(
        self,
        url: str,
        *,
        include_3d_models: bool = False,
    ) -> dict[str, Any]:
        # Validate URL & public DNS synchronously so bad/SSRF URLs fail fast with HTTP 400.
        validate_public_https_url(url)

        def _work() -> dict[str, Any]:
            tmp_root = self.paths.home / "tmp"
            stage_dir, stage_lock_fd = create_locked_stage_dir(
                tmp_root,
                "xcode-url-",
                stop_event=self.stop_event,
            )
            try:
                archive_path = download_user_xcode_url(
                    url,
                    stage_dir,
                    max_bytes=self.config.max_upload_bytes,
                    stop_event=self.stop_event,
                    on_socket_open=self._register_transfer_socket,
                    on_socket_close=self._unregister_transfer_socket,
                )
                result = setup_x86sim_xcode_parts(
                    archive_path,
                    include_3d_models=include_3d_models,
                    paths=self.paths,
                    env_overrides=self._native_env(),
                )
                with contextlib.suppress(SimboxError):
                    self._ensure_upstream_serve()
                return result
            finally:
                try:
                    with contextlib.suppress(OSError):
                        shutil.rmtree(stage_dir)
                finally:
                    release_stage_lock(stage_lock_fd)

        return self.start_job(
            "setup-xcode-url",
            "Downloading user-supplied Xcode archive and extracting simulator parts",
            _work,
        )

    def trigger_setup_xcode_staged_file(
        self,
        staged_file: Path,
        stage_dir: Path,
        *,
        include_3d_models: bool = False,
        consume_upload_slot: bool = False,
        stage_lock_fd: int | None = None,
    ) -> dict[str, Any]:
        """Run ``setup_x86sim_xcode_parts`` on an uploaded file and clean up stage_dir afterward."""

        def _work() -> dict[str, Any]:
            try:
                result = setup_x86sim_xcode_parts(
                    staged_file,
                    include_3d_models=include_3d_models,
                    paths=self.paths,
                    env_overrides=self._native_env(),
                )
                with contextlib.suppress(SimboxError):
                    self._ensure_upstream_serve()
                return result
            finally:
                try:
                    with contextlib.suppress(OSError):
                        shutil.rmtree(stage_dir)
                finally:
                    release_stage_lock(stage_lock_fd)

        try:
            return self.start_job(
                "setup-xcode-upload",
                "Extracting simulator parts from uploaded Xcode archive",
                _work,
                consume_upload_slot=consume_upload_slot,
            )
        except BaseException:
            if consume_upload_slot:
                self.release_upload_slot()
            try:
                with contextlib.suppress(OSError):
                    shutil.rmtree(stage_dir)
            finally:
                release_stage_lock(stage_lock_fd)
            raise

    def trigger_setup_dev(self, mode: str = "no-xcode") -> dict[str, Any]:
        clean_mode = mode.strip().lower()
        if clean_mode != "no-xcode":
            raise HostCheckError(
                f"Unsupported dev setup mode {mode!r} in web console (expected 'no-xcode')"
            )

        def _work() -> dict[str, Any]:
            turbo = NativeTurboClient(paths=self.paths, env_overrides=self._native_env())
            out = turbo.dev_setup("all", mode=clean_mode)
            return {"mode": clean_mode, "output": str(out)}

        return self.start_job(
            "setup-dev",
            "Bootstrapping Mac-free Swift & xtool dev toolchain (no-xcode mode)",
            _work,
        )

    def trigger_boot_device(
        self,
        *,
        name: str | None = None,
        preset: str | None = None,
        gpu: str | None = None,
        start_proxy: bool = True,
    ) -> dict[str, Any]:
        caps = self._require_simulator_host(boot=True)
        clean_name = validate_device_name(name or self.config.default_device)
        clean_preset = validate_preset_slug(preset or self.config.default_preset)
        clean_gpu = validate_gpu_selector(gpu or self.config.gpu)

        def _work() -> dict[str, Any]:
            client = NativeSimulatorClient(paths=self.paths, env_overrides=self._native_env())
            existing = {d.name for d in client.list_devices(timeout=20.0)}
            created = False
            if clean_name not in existing:
                client.create_device(
                    clean_name,
                    clean_preset,
                    gpu=clean_gpu,
                    strict_preset=True,
                )
                created = True
            boot_res = client.start_device(clean_name, gpu=clean_gpu)
            boot_res.require_ready()
            upstream_started = False
            if start_proxy:
                with contextlib.suppress(SimboxError):
                    upstream_started = self._ensure_upstream_serve(caps)
            return {
                "device": clean_name,
                "preset": clean_preset,
                "created": created,
                "boot": boot_res.to_dict(),
                "upstream_started": upstream_started,
            }

        return self.start_job(
            "boot-device",
            f"Creating/booting simulator {clean_name} ({clean_preset})",
            _work,
        )

    def trigger_freeze_or_thaw(self, name: str, *, freeze: bool) -> dict[str, Any]:
        clean_name = validate_device_name(name)
        kind = "freeze-device" if freeze else "thaw-device"
        verb = "Freezing" if freeze else "Thawing"

        def _work() -> dict[str, Any]:
            turbo = NativeTurboClient(paths=self.paths, env_overrides=self._native_env())
            if freeze:
                frozen_record = turbo.freeze_device(clean_name)
                return frozen_record.to_dict()
            return turbo.thaw_device(clean_name)

        return self.start_job(kind, f"{verb} simulator {clean_name}", _work)

    def start_auto_bootstrap(self) -> dict[str, Any] | None:
        """Run configured first-boot automation asynchronously without blocking HTTP startup."""
        if not self.config.auto_bootstrap:
            return None

        def _work() -> dict[str, Any]:
            steps: list[str] = []
            if self.config.auto_install_engine and not get_x86sim_status(self.paths).installed:
                install_x86sim(paths=self.paths)
                self.invalidate_state_cache()
                steps.append("installed x86sim")

            caps = self._startup_capabilities()
            if caps.mode in {"full", "native"} and get_x86sim_status(self.paths).installed:
                client = NativeSimulatorClient(paths=self.paths, env_overrides=self._native_env())
                if self.config.auto_fetch_runtime:
                    downloaded_builds = {
                        r.build for r in client.list_runtimes("all", timeout=20.0) if r.downloaded
                    }
                    if self.config.auto_fetch_runtime not in downloaded_builds:
                        client.fetch_runtime(self.config.auto_fetch_runtime)
                        steps.append(f"fetched runtime {self.config.auto_fetch_runtime}")

                readiness = client.status(timeout=20.0)
                if "Apple's simulator parts" in readiness.missing_assets:
                    if self.config.xcode_url:
                        tmp_root = self.paths.home / "tmp"
                        stage_dir, stage_lock_fd = create_locked_stage_dir(
                            tmp_root,
                            "xcode-boot-",
                            stop_event=self.stop_event,
                        )
                        try:
                            archive_path = download_user_xcode_url(
                                self.config.xcode_url,
                                stage_dir,
                                max_bytes=self.config.max_upload_bytes,
                                stop_event=self.stop_event,
                                on_socket_open=self._register_transfer_socket,
                                on_socket_close=self._unregister_transfer_socket,
                            )
                            setup_x86sim_xcode_parts(
                                archive_path,
                                paths=self.paths,
                                env_overrides=self._native_env(),
                            )
                            steps.append("extracted BYO Xcode parts from SIMBOX_XCODE_URL")
                        finally:
                            try:
                                with contextlib.suppress(OSError):
                                    shutil.rmtree(stage_dir)
                            finally:
                                release_stage_lock(stage_lock_fd)
                    else:
                        local_imports = self.list_local_imports()
                        if local_imports:
                            chosen = self._imports_dir() / local_imports[0]
                            setup_x86sim_xcode_parts(
                                chosen,
                                paths=self.paths,
                                env_overrides=self._native_env(),
                            )
                            steps.append(
                                f"extracted BYO Xcode parts from imports/{local_imports[0]}"
                            )

                if self._ensure_upstream_serve(caps):
                    steps.append("started loopback x86sim serve")

            if self.config.auto_dev_mode == "no-xcode":
                turbo = NativeTurboClient(paths=self.paths, env_overrides=self._native_env())
                turbo.dev_setup("all", mode="no-xcode")
                steps.append("bootstrapped simbox dev (no-xcode)")

            return {"steps": steps}

        return self.start_job("auto-bootstrap", "Running clean-room first-boot bootstrap", _work)

"""Hardened HTTPS networking, redirect validation, bounded streaming, and GitHub Releases API."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from simbox import __version__
from simbox.core.fs import read_bounded_regular_bytes
from simbox.errors import EngineInstallError

if TYPE_CHECKING:
    import socket
    import urllib.request

    from _typeshed import SupportsWrite

USER_AGENT = f"simbox/{__version__}"
ALLOWED_API_HOSTS = frozenset({"api.github.com"})
ALLOWED_DOWNLOAD_HOSTS = frozenset(
    {
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
MAX_RELEASES_JSON_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_CHECKSUMS_BYTES = 1 * 1024 * 1024  # 1 MiB
MAX_ARCHIVE_DOWNLOAD_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
MAX_REDIRECTS = 5
CONNECT_TIMEOUT_PER_ADDRESS = 5.0
DOWNLOAD_CHUNK_SIZE = 1024 * 1024  # 1 MiB
_ASCII_UINT_RE = re.compile(r"[0-9]+")
_CONTENT_RANGE_RE = re.compile(r"^bytes\s+([0-9]+)-([0-9]+)/([0-9]+)$")
_MAX_CONTENT_LENGTH_RAW_CHARS = 256
_MAX_CONTENT_LENGTH_DIGITS = 64
_MAX_CONTENT_LENGTH_BITS = 212  # ~6.5e63, safely below CPython's 4300-digit int-to-str limit


def validate_https_url(url: str, *, allowed_hosts: frozenset[str]) -> str:
    """Validate that url uses HTTPS, has no userinfo, and targets an allowlisted host."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError as exc:
        raise EngineInstallError(f"Malformed URL {url!r}: {exc}") from exc

    if parsed.scheme.lower() != "https":
        raise EngineInstallError(f"Refusing non-HTTPS URL: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise EngineInstallError(f"Refusing URL with embedded credentials: {url!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise EngineInstallError(f"Malformed URL {url!r}: {exc}") from exc
    if port is not None and port != 443:
        raise EngineInstallError(
            f"Refusing URL with non-default HTTPS port {port}: {url!r} (only port 443 is allowed)"
        )
    hostname = (parsed.hostname or "").lower()
    if hostname not in allowed_hosts:
        allowed = ", ".join(sorted(allowed_hosts))
        raise EngineInstallError(
            f"Refusing request to untrusted host {hostname!r} (allowed: {allowed})"
        )
    return url


def get_redirect_handler_class() -> type[Any]:
    """Lazily define AllowlistedRedirectHandler to avoid eager urllib.request imports."""
    existing = globals().get("_AllowlistedRedirectHandler")
    if existing is not None:
        return existing

    import urllib.request

    class _AllowlistedRedirectHandler(urllib.request.HTTPRedirectHandler):
        """Redirect handler enforcing HTTPS, hostname allowlist, and max redirect hops."""

        def __init__(
            self,
            allowed_hosts: frozenset[str],
            *,
            max_redirects: int = MAX_REDIRECTS,
        ) -> None:
            super().__init__()
            self._allowed_hosts = allowed_hosts
            self._max_redirects = max_redirects
            self._redirect_count = 0

        def redirect_request(
            self,
            req: urllib.request.Request,
            fp: Any,
            code: int,
            msg: str,
            headers: Any,
            newurl: str,
        ) -> urllib.request.Request | None:
            self._redirect_count += 1
            try:
                if self._redirect_count > self._max_redirects:
                    raise EngineInstallError(
                        f"Too many HTTP redirects (>{self._max_redirects}) for {req.full_url}"
                    )
                resolved_url = urllib.parse.urljoin(req.full_url, newurl)
                validate_https_url(resolved_url, allowed_hosts=self._allowed_hosts)
            except Exception:
                if fp is not None:
                    with contextlib.suppress(Exception):
                        fp.close()
                raise
            return super().redirect_request(req, fp, code, msg, headers, resolved_url)

    globals()["_AllowlistedRedirectHandler"] = _AllowlistedRedirectHandler
    return _AllowlistedRedirectHandler


def _connect(address: tuple[str, int], timeout: Any, source: Any = None) -> socket.socket:
    """Connect to the first address that answers, so one dead server cannot use up the timeout."""
    import socket

    # urllib passes a marker object when the caller gave no timeout.
    given = timeout is None or isinstance(timeout, (int, float))
    limit = timeout if given else socket.getdefaulttimeout()
    short = (
        CONNECT_TIMEOUT_PER_ADDRESS if limit is None else min(limit, CONNECT_TIMEOUT_PER_ADDRESS)
    )
    host, port = address
    found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    # getaddrinfo leaves the network interface out of a link-local IPv6 address's text.
    scopes = [f"%{info[4][3]}" if len(info[4]) == 4 and info[4][3] else "" for info in found]
    *others, last = [
        (f"{info[4][0]}{scope}", port) for info, scope in zip(found, scopes, strict=True)
    ]
    for candidate in others:
        with contextlib.suppress(OSError):
            sock = socket.create_connection(candidate, short, source)
            sock.settimeout(limit)
            return sock
    return socket.create_connection(last, limit, source)


def _https_handler() -> urllib.request.HTTPSHandler:
    import http.client
    import urllib.request

    class Connection(http.client.HTTPSConnection):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            super().__init__(*args, **kwargs)
            self._create_connection = _connect

    class Handler(urllib.request.HTTPSHandler):
        def do_open(self, http_class: Any, req: urllib.request.Request, **kwargs: Any) -> Any:
            return super().do_open(Connection, req, **kwargs)

    return Handler()


def build_url_opener(allowed_hosts: frozenset[str]) -> urllib.request.OpenerDirector:
    """Build a urllib OpenerDirector protected by strict HTTPS redirect validation."""
    import urllib.request

    handler_cls = get_redirect_handler_class()
    return urllib.request.build_opener(
        handler_cls(allowed_hosts, max_redirects=MAX_REDIRECTS), _https_handler()
    )


def _get_header_values(headers: Any, name: str) -> list[Any]:
    """Return all non-None values for an HTTP header name from HTTPMessage or mapping headers."""
    if headers is None:
        return []
    get_all = getattr(headers, "get_all", None)
    if callable(get_all):
        values = get_all(name)
        if values is None:
            return []
        if isinstance(values, (list, tuple)):
            return [v for v in values if v is not None]
        return [values]
    items = getattr(headers, "items", None)
    if callable(items):
        target = name.lower()
        return [
            v for k, v in items() if isinstance(k, str) and k.lower() == target and v is not None
        ]
    get = getattr(headers, "get", None)
    if callable(get):
        value = get(name)
        if value is None:
            value = get(name.lower())
        return [] if value is None else [value]
    return []


def _declared_content_length(resp: Any, *, url: str) -> int | None:
    """Return a validated non-negative Content-Length from resp headers, if declared.

    Per RFC 9112 §6.3, Transfer-Encoding overrides Content-Length. Because CPython's
    ``http.client.HTTPResponse`` only decodes a single ``chunked`` transfer coding,
    any unsupported or undecoded Transfer-Encoding framing fails closed with
    EngineInstallError before opening/streaming the response.
    Repeated or comma-separated identical ASCII decimal values are accepted per
    RFC 9110 §8.6; malformed, negative, non-ASCII, oversized, or conflicting
    Content-Length values fail closed with EngineInstallError per RFC 9112 §6.3.
    """
    headers = getattr(resp, "headers", None)
    if headers is None:
        return None

    te_tokens: list[str] = []
    for raw_te in _get_header_values(headers, "Transfer-Encoding"):
        if not isinstance(raw_te, str):
            raise EngineInstallError(f"Unsupported Transfer-Encoding header received from {url}")
        for part in raw_te.split(","):
            token = part.strip(" \t").lower()
            if token:
                te_tokens.append(token)
    if te_tokens:
        if te_tokens != ["chunked"] or getattr(resp, "chunked", False) is not True:
            raise EngineInstallError(
                f"Unsupported Transfer-Encoding framing received from {url}: {', '.join(te_tokens)}"
            )
        return None

    raw_values = _get_header_values(headers, "Content-Length")
    if not raw_values:
        return None

    parsed_values: set[int] = set()
    for raw in raw_values:
        if isinstance(raw, bool):
            raise EngineInstallError(f"Invalid Content-Length header received from {url}")
        if isinstance(raw, int):
            if raw < 0:
                raise EngineInstallError(f"Invalid Content-Length header received from {url}")
            if raw.bit_length() > _MAX_CONTENT_LENGTH_BITS:
                raise EngineInstallError(
                    f"Response from {url} declared an oversized Content-Length header"
                )
            parsed_values.add(raw)
            continue
        if not isinstance(raw, str):
            raise EngineInstallError(f"Invalid Content-Length header received from {url}")
        for part in raw.split(","):
            token = part.strip(" \t")
            if _ASCII_UINT_RE.fullmatch(token) is None:
                raise EngineInstallError(f"Invalid Content-Length header received from {url}")
            # Guard both significant digit count and raw token length so absurdly padded
            # headers (including >4300-digit values that exceed CPython's int-to-str
            # limit in HTTPResponse.begin()) fail closed consistently across Python versions.
            normalized = token.lstrip("0") or "0"
            if len(normalized) > _MAX_CONTENT_LENGTH_DIGITS:
                raise EngineInstallError(
                    f"Response from {url} declared an oversized Content-Length header"
                )
            if len(token) > _MAX_CONTENT_LENGTH_RAW_CHARS:
                raise EngineInstallError(f"Invalid Content-Length header received from {url}")
            parsed_values.add(int(normalized))

    if len(parsed_values) > 1:
        raise EngineInstallError(f"Conflicting Content-Length headers received from {url}")
    return next(iter(parsed_values))


def _validate_declared_content_length(resp: Any, *, max_bytes: int, url: str) -> int | None:
    """Validate declared Content-Length headers and fail fast if they exceed max_bytes."""
    declared = _declared_content_length(resp, url=url)
    if declared is not None and declared > max_bytes:
        raise EngineInstallError(
            f"Response from {url} declared Content-Length of {declared} bytes, "
            f"exceeding size limit of {max_bytes} bytes"
        )
    return declared


def _extract_response_socket(resp: Any) -> Any:
    """Best-effort lookup of the underlying socket for per-read deadline enforcement."""
    fp = getattr(resp, "fp", None)
    raw = getattr(fp, "raw", None) if fp is not None else None
    sock = getattr(raw, "_sock", None) if raw is not None else None
    if sock is not None and callable(getattr(sock, "settimeout", None)):
        return sock
    return None


def _parse_content_range(
    resp: Any,
    *,
    expected_start: int,
    max_bytes: int,
    url: str,
) -> tuple[int, int, int]:
    """Validate RFC 9110 Content-Range for a 206 suffix resume response."""
    headers = getattr(resp, "headers", None)
    raw_values = _get_header_values(headers, "Content-Range")
    if len(raw_values) != 1 or not isinstance(raw_values[0], str):
        raise EngineInstallError(f"Missing or invalid Content-Range header received from {url}")
    match = _CONTENT_RANGE_RE.fullmatch(raw_values[0].strip())
    if match is None:
        raise EngineInstallError(f"Malformed Content-Range header received from {url}")
    raw_start, raw_end, raw_total = match.groups()
    for token in (raw_start, raw_end, raw_total):
        normalized = token.lstrip("0") or "0"
        if (
            len(normalized) > _MAX_CONTENT_LENGTH_DIGITS
            or len(token) > _MAX_CONTENT_LENGTH_RAW_CHARS
        ):
            raise EngineInstallError(f"Oversized Content-Range header received from {url}")
    start, end, total = int(raw_start), int(raw_end), int(raw_total)
    if start != expected_start or start > end or end != total - 1:
        raise EngineInstallError(
            f"Mismatched Content-Range ({start}-{end}/{total}) for resume offset "
            f"{expected_start} from {url}"
        )
    if total > max_bytes:
        raise EngineInstallError(
            f"Response from {url} declared Content-Range total of {total} bytes, "
            f"exceeding size limit of {max_bytes} bytes"
        )
    return start, end, total


def read_bounded_stream(
    resp: Any,
    *,
    max_bytes: int,
    deadline: float,
    url: str,
    sink: SupportsWrite[bytes] | None = None,
    sock: Any = None,
    progress: Callable[[int, int | None], None] | None = None,
    initial_bytes: int = 0,
    total_bytes_override: int | None = None,
) -> bytes:
    """Stream from an HTTP response with strict byte limit, deadline, and Content-Length checks."""
    declared = _validate_declared_content_length(resp, max_bytes=max_bytes, url=url)
    expected_total = (
        total_bytes_override
        if total_bytes_override is not None
        else (initial_bytes + declared if declared is not None else None)
    )
    # When a server sends repeated identical Content-Length values (e.g. "9, 9"),
    # CPython's HTTPResponse leaves resp.length = None and would read until connection EOF.
    # Bound non-chunked HTTPResponse reads to the validated length before the first read.
    if (
        declared is not None
        and getattr(resp, "chunked", None) is False
        and getattr(resp, "length", -1) is None
    ):
        resp.length = declared
    active_sock = (
        sock
        if (sock is not None and callable(getattr(sock, "settimeout", None)))
        else _extract_response_socket(resp)
    )
    read_fn = resp.read1 if callable(getattr(resp, "read1", None)) else resp.read
    chunks: list[bytes] = []
    total_bytes = 0
    orig_timeout: float | None = None
    if active_sock is not None:
        try:
            orig_timeout = active_sock.gettimeout()
        except (AttributeError, OSError):
            # Leave the socket untouched if its original mode cannot be restored.
            active_sock = None
    try:
        while True:
            remaining_time = deadline - time.monotonic()
            if remaining_time <= 0.0:
                raise EngineInstallError(f"Download from {url} exceeded wall-clock deadline")
            if active_sock is not None:
                # None or nonblocking (0.0) wait up to the remaining deadline so a
                # nonblocking read1() returning None/b"" on EAGAIN never silently truncates
                # an undeclared-length body; finally: always restores orig_timeout.
                if orig_timeout is not None and orig_timeout > 0.0:
                    remaining_time = min(orig_timeout, remaining_time)
                with contextlib.suppress(OSError):
                    active_sock.settimeout(remaining_time)
            try:
                chunk = read_fn(DOWNLOAD_CHUNK_SIZE)
            except TimeoutError as exc:
                raise EngineInstallError(
                    f"Download from {url} exceeded wall-clock deadline"
                ) from exc
            if chunk is None:
                raise EngineInstallError(
                    f"Download from {url} failed: nonblocking stream returned no data before EOF"
                )
            if not chunk:
                break
            total_bytes += len(chunk)
            if total_bytes > max_bytes:
                raise EngineInstallError(
                    f"Response from {url} exceeded size limit of {max_bytes} bytes"
                )
            if declared is not None and total_bytes > declared:
                raise EngineInstallError(
                    f"Download from {url} exceeded declared Content-Length: received {total_bytes} "
                    f"of {declared} bytes"
                )
            if sink is not None:
                sink.write(chunk)
            else:
                chunks.append(chunk)
            if progress is not None:
                progress(initial_bytes + total_bytes, expected_total)
    finally:
        if active_sock is not None:
            with contextlib.suppress(OSError):
                active_sock.settimeout(orig_timeout)
    if declared is not None and total_bytes < declared:
        raise EngineInstallError(
            f"Download from {url} was truncated: received {total_bytes} of "
            f"{declared} bytes declared by Content-Length"
        )
    return b"" if sink is not None else b"".join(chunks)


def fetch_github_releases(
    api_url: str,
    *,
    tag: str | None = None,
    timeout: float = 30.0,
    product_name: str = "release",
    allowed_hosts: frozenset[str] = ALLOWED_API_HOSTS,
    opener_factory: Callable[[frozenset[str]], Any] | None = None,
    json_loader: Callable[[str], Any] = json.loads,
) -> list[dict[str, Any]]:
    """Fetch GitHub Releases list or single tag release JSON with strict HTTPS & size caps."""
    import http.client
    import urllib.error
    import urllib.request

    base_url = api_url.rstrip("/")
    if tag is not None:
        quoted_tag = urllib.parse.quote(tag, safe="")
        target_url = f"{base_url}/tags/{quoted_tag}"
    else:
        target_url = f"{base_url}?per_page=50" if "?" not in base_url else base_url

    validate_https_url(target_url, allowed_hosts=allowed_hosts)
    req = urllib.request.Request(  # noqa: S310  # HTTPS scheme and host validated above
        target_url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
        },
    )
    opener = (opener_factory or build_url_opener)(allowed_hosts)
    deadline = time.monotonic() + timeout
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw_bytes = read_bounded_stream(
                resp,
                max_bytes=MAX_RELEASES_JSON_BYTES,
                deadline=deadline,
                url=target_url,
            )
        payload = json_loader(raw_bytes.decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if tag is not None and exc.code == 404:
            raise EngineInstallError(
                f"Release tag {tag!r} was not found in {product_name} releases"
            ) from exc
        raise EngineInstallError(
            f"Failed to fetch {product_name} releases from {target_url}: {exc}"
        ) from exc
    except EngineInstallError:
        raise
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        json.JSONDecodeError,
        UnicodeDecodeError,
        OSError,
        ValueError,
    ) as exc:
        raise EngineInstallError(
            f"Failed to fetch {product_name} releases from {target_url}: {exc}"
        ) from exc

    if tag is not None:
        if not isinstance(payload, dict):
            raise EngineInstallError(
                "Unexpected GitHub release-by-tag response format (expected JSON object)"
            )
        return [payload]

    if not isinstance(payload, list):
        raise EngineInstallError("Unexpected GitHub releases response format (expected JSON list)")
    if any(not isinstance(item, dict) for item in payload):
        raise EngineInstallError(
            "Unexpected GitHub releases response format (expected list of JSON objects)"
        )
    return payload


def _is_valid_if_range_value(value: str) -> bool:
    return bool(value) and len(value) <= 512 and all(32 <= ord(ch) <= 126 for ch in value)


def _extract_if_range_validator(resp: Any) -> str | None:
    """Extract a strong ETag or Last-Modified validator suitable for RFC 9110 If-Range."""
    headers = getattr(resp, "headers", None)
    etag_values = _get_header_values(headers, "ETag")
    if len(etag_values) == 1 and isinstance(etag_values[0], str):
        etag = etag_values[0].strip()
        if (
            len(etag) >= 2
            and etag.startswith('"')
            and etag.endswith('"')
            and _is_valid_if_range_value(etag)
        ):
            return etag
    lm_values = _get_header_values(headers, "Last-Modified")
    if len(lm_values) == 1 and isinstance(lm_values[0], str):
        lm = lm_values[0].strip()
        if len(lm) <= 128 and _is_valid_if_range_value(lm):
            return lm
    return None


def _read_part_validator(meta_path: Path) -> str | None:
    """Read a previously persisted If-Range validator without following symlinks."""
    try:
        validator = read_bounded_regular_bytes(meta_path, 1024).decode("utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    if not _is_valid_if_range_value(validator) or validator.startswith(("W/", "w/")):
        return None
    return validator


def _write_part_validator(meta_path: Path, validator: str | None) -> None:
    """Persist or remove the If-Range validator sidecar for a partial download."""
    if validator is None:
        with contextlib.suppress(OSError):
            meta_path.unlink(missing_ok=True)
        return
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )
    fd = os.open(meta_path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise EngineInstallError(f"Refusing non-regular partial metadata file: {meta_path}")
        os.ftruncate(fd, 0)
        with os.fdopen(fd, "wb") as out:
            fd = -1
            out.write(validator.encode("utf-8"))
            out.flush()
            os.fsync(out.fileno())
    except BaseException:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
        raise


def download_https_file(
    url: str,
    dest_path: Path,
    *,
    timeout: float = 120.0,
    max_bytes: int = MAX_ARCHIVE_DOWNLOAD_BYTES,
    allowed_hosts: frozenset[str] = ALLOWED_DOWNLOAD_HOSTS,
    opener_factory: Callable[[frozenset[str]], Any] | None = None,
    resume: bool = True,
    progress: Callable[[int, int | None], None] | None = None,
) -> Path:
    """Download an HTTPS file with Range resume, redirect allowlisting, and atomic rename."""
    import http.client
    import urllib.error
    import urllib.request

    validate_https_url(url, allowed_hosts=allowed_hosts)
    try:
        dest_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise EngineInstallError(
            f"Failed to prepare download directory {dest_path.parent}: {exc}"
        ) from exc

    part_path = dest_path.with_name(f".{dest_path.name}.part")
    meta_digest = hashlib.sha256(dest_path.name.encode("utf-8")).hexdigest()[:24]
    part_meta_path = dest_path.with_name(f".simbox-dl-{meta_digest}.meta")
    resume_offset = 0
    resume_validator: str | None = None
    try:
        part_stat = os.lstat(part_path)
    except FileNotFoundError:
        part_stat = None
    except OSError as exc:
        raise EngineInstallError(f"Failed to inspect partial file {part_path}: {exc}") from exc
    if part_stat is not None:
        if not stat.S_ISREG(part_stat.st_mode):
            raise EngineInstallError(f"Refusing non-regular partial download file: {part_path}")
        if resume and 0 < part_stat.st_size < max_bytes:
            saved_validator = _read_part_validator(part_meta_path)
            if saved_validator is not None:
                resume_offset = part_stat.st_size
                resume_validator = saved_validator

    req_headers: dict[str, str] = {"User-Agent": USER_AGENT}
    if resume_offset > 0 and resume_validator is not None:
        req_headers["Range"] = f"bytes={resume_offset}-"
        req_headers["If-Range"] = resume_validator
    req = urllib.request.Request(url, headers=req_headers)  # noqa: S310  # validated above
    opener = (opener_factory or build_url_opener)(allowed_hosts)
    deadline = time.monotonic() + timeout
    discard_part = False
    succeeded = False
    try:
        with opener.open(req, timeout=min(timeout, 60.0)) as resp:
            status = getattr(resp, "status", None)
            if status is None:
                status = getattr(resp, "code", None)
            if status == 206:
                if resume_offset <= 0:
                    discard_part = True
                    raise EngineInstallError(
                        f"Unexpected HTTP 206 Partial Content from {url} without Range request"
                    )
                try:
                    start, end, total = _parse_content_range(
                        resp, expected_start=resume_offset, max_bytes=max_bytes, url=url
                    )
                    expected_chunk = end - start + 1
                    declared = _validate_declared_content_length(
                        resp, max_bytes=max_bytes - resume_offset, url=url
                    )
                    if declared is not None and declared != expected_chunk:
                        raise EngineInstallError(
                            f"Mismatched Content-Length ({declared}) and Content-Range "
                            f"({expected_chunk}) from {url}"
                        )
                except EngineInstallError:
                    discard_part = True
                    raise
                flags = (
                    os.O_WRONLY
                    | os.O_APPEND
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_CLOEXEC", 0)
                )
                fd = os.open(part_path, flags)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode) or st.st_size != resume_offset:
                        raise EngineInstallError(
                            f"Partial download file changed unexpectedly: {part_path}"
                        )
                except BaseException:
                    os.close(fd)
                    raise
                with os.fdopen(fd, "ab") as out:
                    read_bounded_stream(
                        resp,
                        max_bytes=expected_chunk,
                        deadline=deadline,
                        url=url,
                        sink=out,
                        progress=progress,
                        initial_bytes=resume_offset,
                        total_bytes_override=total,
                    )
                    out.flush()
                    if out.tell() != total:
                        raise EngineInstallError(
                            f"Download from {url} was truncated: received {out.tell()} of "
                            f"{total} bytes"
                        )
                    os.fsync(out.fileno())
            elif status in (None, 200):
                _validate_declared_content_length(resp, max_bytes=max_bytes, url=url)
                _write_part_validator(part_meta_path, None)
                flags = (
                    os.O_WRONLY
                    | os.O_CREAT
                    | getattr(os, "O_NOFOLLOW", 0)
                    | getattr(os, "O_NONBLOCK", 0)
                    | getattr(os, "O_CLOEXEC", 0)
                )
                fd = os.open(part_path, flags, 0o600)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise EngineInstallError(
                            f"Refusing non-regular partial download file: {part_path}"
                        )
                    os.ftruncate(fd, 0)
                except BaseException:
                    os.close(fd)
                    raise
                with os.fdopen(fd, "wb") as out:
                    if resume:
                        _write_part_validator(part_meta_path, _extract_if_range_validator(resp))
                    read_bounded_stream(
                        resp,
                        max_bytes=max_bytes,
                        deadline=deadline,
                        url=url,
                        sink=out,
                        progress=progress,
                    )
                    out.flush()
                    os.fsync(out.fileno())
            else:
                raise EngineInstallError(f"Unexpected HTTP status {status} downloading {url}")
        os.replace(part_path, dest_path)
        succeeded = True
        with contextlib.suppress(OSError):
            part_meta_path.unlink(missing_ok=True)
    except EngineInstallError as exc:
        msg = str(exc)
        if "exceeded size limit" in msg or "exceeded declared Content-Length" in msg:
            discard_part = True
        raise
    except urllib.error.HTTPError as exc:
        if exc.code == 416:
            discard_part = True
            raise EngineInstallError(
                f"Failed to resume download from {url} (HTTP 416 Range Not Satisfiable)"
            ) from exc
        raise EngineInstallError(
            f"Failed to download {url} (HTTP {exc.code}: {exc.reason})"
        ) from exc
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        TimeoutError,
        UnicodeDecodeError,
        OSError,
        ValueError,
    ) as exc:
        raise EngineInstallError(f"Failed to download {url}: {exc}") from exc
    finally:
        if discard_part or (not resume and not succeeded):
            with contextlib.suppress(OSError):
                part_path.unlink(missing_ok=True)
            with contextlib.suppress(OSError):
                part_meta_path.unlink(missing_ok=True)
    return dest_path

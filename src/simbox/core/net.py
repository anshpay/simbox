"""Hardened HTTPS networking, redirect validation, bounded streaming, and GitHub Releases API."""

from __future__ import annotations

import contextlib
import json
import re
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO

from simbox import __version__
from simbox.errors import EngineInstallError

if TYPE_CHECKING:
    import urllib.request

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
DOWNLOAD_CHUNK_SIZE = 1024 * 1024  # 1 MiB
_ASCII_UINT_RE = re.compile(r"[0-9]+")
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


def build_url_opener(allowed_hosts: frozenset[str]) -> urllib.request.OpenerDirector:
    """Build a urllib OpenerDirector protected by strict HTTPS redirect validation."""
    import urllib.request

    handler_cls = get_redirect_handler_class()
    return urllib.request.build_opener(handler_cls(allowed_hosts, max_redirects=MAX_REDIRECTS))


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


def read_bounded_stream(
    resp: Any,
    *,
    max_bytes: int,
    deadline: float,
    url: str,
    sink: BinaryIO | None = None,
    sock: Any = None,
) -> bytes:
    """Stream from an HTTP response with strict byte limit, deadline, and Content-Length checks."""
    declared = _validate_declared_content_length(resp, max_bytes=max_bytes, url=url)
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
    return payload


def download_https_file(
    url: str,
    dest_path: Path,
    *,
    timeout: float = 120.0,
    max_bytes: int = MAX_ARCHIVE_DOWNLOAD_BYTES,
    allowed_hosts: frozenset[str] = ALLOWED_DOWNLOAD_HOSTS,
    opener_factory: Callable[[frozenset[str]], Any] | None = None,
) -> Path:
    """Download an HTTPS file with redirect allowlisting, byte caps, and incomplete cleanup."""
    import http.client
    import urllib.error
    import urllib.request

    validate_https_url(url, allowed_hosts=allowed_hosts)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310  # validated above
    opener = (opener_factory or build_url_opener)(allowed_hosts)
    deadline = time.monotonic() + timeout
    dest_opened = False
    completed = False
    try:
        with opener.open(req, timeout=timeout) as resp:
            _validate_declared_content_length(resp, max_bytes=max_bytes, url=url)
            with dest_path.open("wb") as out:
                dest_opened = True
                read_bounded_stream(
                    resp,
                    max_bytes=max_bytes,
                    deadline=deadline,
                    url=url,
                    sink=out,
                )
        completed = True
    except EngineInstallError:
        raise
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
        if dest_opened and not completed:
            with contextlib.suppress(OSError):
                dest_path.unlink(missing_ok=True)
    return dest_path

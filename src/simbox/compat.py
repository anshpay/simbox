"""Upstream engine compatibility baselines, version helpers, and drift warnings."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

logger = logging.getLogger("simbox.compat")

X86SIM_NONBLOCKING_AOT_MIN_VERSION = "0.13.1"

_TAG_PREFIX_RE = re.compile(r"^[vV](?=[0-9])", re.ASCII)
_SEMVER_RE = re.compile(
    r"^(?P<major>[0-9]+)\.(?P<minor>[0-9]+)(?:\.(?P<patch>[0-9]+))?"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z",
    re.ASCII,
)
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z", re.ASCII)

_NumKey = tuple[int, str]
_PreToken = tuple[int, _NumKey, str]
_VersionKey = tuple[_NumKey, _NumKey, _NumKey, int, tuple[_PreToken, ...]]


@dataclass(frozen=True)
class UpstreamBaseline:
    """Verified upstream release baseline for an external engine."""

    engine: str
    repo: str
    verified_tag: str
    verified_version: str
    notes: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "engine": self.engine,
            "repo": self.repo,
            "verified_tag": self.verified_tag,
            "verified_version": self.verified_version,
            "notes": self.notes,
        }


UPSTREAM_COMPAT_BASELINES: dict[str, UpstreamBaseline] = {
    "x86sim": UpstreamBaseline(
        engine="x86sim",
        repo="x86sim/x86sim",
        verified_tag="v0.12.9",
        verified_version="0.12.9",
        notes=(
            "Verified zero-VM Apple 27.2 Simulator CLI & JSON schema baseline "
            "(x86sim >= 0.13.1 adds non-blocking AOT installs)."
        ),
    ),
    "reims-vgpu": UpstreamBaseline(
        engine="reims-vgpu",
        repo="steelbrain/reims-vgpu",
        verified_tag="2026-12-07.abc5591",
        verified_version="2026-12-07.abc5591",
        notes=(
            "Verified weekly reims-ctl, QEMU/QMP, and Ambrosia vmapple baseline "
            "(weekly releases are retained; nightly-* releases are deleted ~7 days "
            "after publication)."
        ),
    ),
    "xtool": UpstreamBaseline(
        engine="xtool",
        repo="xtool-org/xtool",
        verified_tag="2.0.0-beta.2",
        verified_version="2.0.0-beta.2",
        notes="Verified cross-platform Swift/iOS build & packaging toolchain baseline.",
    ),
}

_ENGINE_ALIASES: dict[str, str] = {
    "x86sim": "x86sim",
    "native": "x86sim",
    "reims": "reims-vgpu",
    "reims-vgpu": "reims-vgpu",
    "xtool": "xtool",
}


def _has_disallowed_chars(value: str) -> bool:
    """Return True if ``value`` contains control chars, line separators, or lone surrogates."""
    return any(
        ord(ch) < 0x20
        or 0x7F <= ord(ch) <= 0x9F
        or 0xD800 <= ord(ch) <= 0xDFFF
        or ch in ("\u2028", "\u2029")
        for ch in value
    )


def _is_reims_nightly_tag(normalized_tag: str) -> bool:
    """Return True if a normalized reims-vgpu tag refers to an ephemeral nightly-* release."""
    return normalized_tag.lower().startswith("nightly-")


def _num_key(digits: str) -> _NumKey:
    """Build an exact, arbitrary-precision comparison key for an ASCII digit run."""
    stripped = digits.lstrip("0") or "0"
    return (len(stripped), stripped)


def _parse_semver_key(raw: str | None) -> _VersionKey | None:
    """Parse an ASCII semver-like release tag/version into a SemVer 2.0.0 comparison key."""
    normalized = normalize_version_tag(raw)
    if normalized is None:
        return None
    match = _SEMVER_RE.match(normalized)
    if match is None:
        return None

    major = _num_key(match.group("major"))
    minor = _num_key(match.group("minor"))
    patch_raw = match.group("patch")
    patch = _num_key(patch_raw) if patch_raw is not None else (1, "0")

    pre_raw = match.group("pre")
    if pre_raw is None:
        return (major, minor, patch, 1, ())

    tokens: list[_PreToken] = []
    for part in pre_raw.split("."):
        if _ASCII_DIGITS_RE.match(part):
            tokens.append((0, _num_key(part), ""))
        else:
            tokens.append((1, (0, ""), part))
    return (major, minor, patch, 0, tuple(tokens))


def normalize_version_tag(raw: str | None) -> str | None:
    """Strip whitespace and leading 'v'/'V' before ASCII digits from a release tag/version.

    Returns ``None`` for non-strings, empty/whitespace-only inputs, or inputs containing
    control characters or lone surrogates.
    """
    if not isinstance(raw, str) or _has_disallowed_chars(raw):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    return _TAG_PREFIX_RE.sub("", cleaned)


def is_at_least_version(observed: str | None, minimum: str) -> bool:
    """Return True if ``observed`` and ``minimum`` are ASCII semver tags with observed >= minimum.

    Follows SemVer 2.0.0 precedence (prereleases sort before their final release; build
    metadata after ``+`` is ignored; numeric prerelease identifiers compare numerically).
    Returns ``False`` without raising on ``None``, non-strings, Unicode digits, control
    characters, or malformed version strings.
    """
    obs_key = _parse_semver_key(observed)
    min_key = _parse_semver_key(minimum)
    if obs_key is None or min_key is None:
        return False
    return obs_key >= min_key


def supports_nonblocking_aot_install(version_or_tag: str | None) -> bool:
    """Return True when an x86sim version/tag is >= 0.13.1 (non-blocking AOT install support)."""
    return is_at_least_version(version_or_tag, X86SIM_NONBLOCKING_AOT_MIN_VERSION)


def get_upstream_baseline(engine: str) -> UpstreamBaseline | None:
    """Return the verified UpstreamBaseline for an engine name or alias."""
    if not isinstance(engine, str) or _has_disallowed_chars(engine):
        return None
    canonical = _ENGINE_ALIASES.get(engine.strip().lower())
    if canonical is None:
        return None
    return UPSTREAM_COMPAT_BASELINES.get(canonical)


def check_upstream_compatibility(
    engine: str,
    version_or_tag: str | None,
    *,
    emit_warning: bool = True,
) -> str | None:
    """Compare an installed or target upstream version against simbox's verified baseline.

    Returns a clear warning message when ``version_or_tag`` differs from the verified
    baseline, or ``None`` when matching or unknown. For ``reims-vgpu`` ``nightly-*`` tags,
    appends expiry guidance explaining that upstream deletes nightly releases ~7 days after
    publication.
    """
    baseline = get_upstream_baseline(engine)
    if baseline is None or not isinstance(version_or_tag, str):
        return None
    observed = normalize_version_tag(version_or_tag)
    if observed is None:
        return None
    expected_refs = {
        ref
        for ref in (
            normalize_version_tag(baseline.verified_tag),
            normalize_version_tag(baseline.verified_version),
        )
        if ref is not None
    }
    if observed in expected_refs:
        return None

    display_ref = version_or_tag.strip()
    warning_msg = (
        f"Upstream {baseline.engine} release {display_ref!r} differs from simbox's "
        f"verified compatibility baseline ({baseline.verified_tag}); "
        "CLI flags or JSON schemas may differ. Pin with '--tag "
        f"{baseline.verified_tag}' if you hit regressions."
    )
    if baseline.engine == "reims-vgpu" and _is_reims_nightly_tag(observed):
        warning_msg += (
            f" Note: upstream {baseline.repo} deletes nightly-* releases ~7 days "
            f"after publication; prefer a weekly release tag (such as {baseline.verified_tag}) "
            "or latest-stable discovery for reproducible installs."
        )
    if emit_warning:
        logger.warning("%s", warning_msg)
    return warning_msg


__all__ = [
    "UPSTREAM_COMPAT_BASELINES",
    "X86SIM_NONBLOCKING_AOT_MIN_VERSION",
    "UpstreamBaseline",
    "check_upstream_compatibility",
    "get_upstream_baseline",
    "is_at_least_version",
    "normalize_version_tag",
    "supports_nonblocking_aot_install",
]

"""Upstream engine compatibility baselines, version helpers, and drift warnings."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Literal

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
    """The upstream release of an external engine that simbox is built for."""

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
        verified_tag="v0.18.0",
        verified_version="0.18.0",
        notes=(
            "Commands and JSON schemas compared with 0.12.9 from public source and "
            "release notes. It has set up and started one iPhone 18 Pro on iOS 27.2 on one "
            "Linux laptop."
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


_Comparison = Literal["matched", "older", "newer", "unknown"]


@dataclass(frozen=True)
class UpstreamCompatStatus:
    """Baseline comparison and version-derived feature hints, without live probing."""

    engine: str
    observed: str | None
    verified_tag: str | None
    verified_version: str | None
    status: _Comparison
    warning: str | None
    features: dict[str, bool]


def _compare_release(baseline: UpstreamBaseline, observed: str | None) -> _Comparison:
    if observed is None:
        return "unknown"
    if observed in (
        normalize_version_tag(baseline.verified_tag),
        normalize_version_tag(baseline.verified_version),
    ):
        return "matched"

    actual = _parse_semver_key(observed)
    verified = _parse_semver_key(baseline.verified_version)
    # Equal precedence (e.g. a different build) does not establish release identity.
    if actual is None or verified is None or actual == verified:
        return "unknown"
    return "older" if actual < verified else "newer"


def _drift_warning(baseline: UpstreamBaseline, display_ref: str, status: _Comparison) -> str:
    direction = f"this release is {status}. " if status in ("older", "newer") else ""
    warning_msg = (
        f"Upstream {baseline.engine} release {display_ref!r} differs from simbox's "
        f"compatibility baseline ({baseline.verified_tag}); "
        f"{direction}CLI flags or JSON schemas may differ. Pin with '--tag "
        f"{baseline.verified_tag}' if you hit regressions."
    )
    if baseline.engine == "reims-vgpu" and _is_reims_nightly_tag(display_ref):
        warning_msg += (
            f" Note: upstream {baseline.repo} deletes nightly-* releases ~7 days "
            f"after publication; prefer a weekly release tag (such as {baseline.verified_tag}) "
            "or latest-stable discovery for reproducible installs."
        )
    return warning_msg


def assess_upstream_compatibility(engine: str, version_or_tag: str | None) -> UpstreamCompatStatus:
    """Compare a release without logging. Only normalized baseline refs count as matched.

    A user can pin another release. Feature thresholds describe expected
    capabilities independently of verification of the full CLI and JSON schema.
    Unknown engines have no baseline. Unordered tags can still trigger drift warnings.
    """
    baseline = get_upstream_baseline(engine)
    observed = normalize_version_tag(version_or_tag)
    if baseline is None:
        return UpstreamCompatStatus(engine, observed, None, None, "unknown", None, {})

    status = _compare_release(baseline, observed)
    warning = None
    if observed is not None and version_or_tag is not None and status != "matched":
        warning = _drift_warning(baseline, version_or_tag.strip(), status)

    features = {}
    if baseline.engine == "x86sim":
        features["nonblocking_aot_install"] = supports_nonblocking_aot_install(observed)
    return UpstreamCompatStatus(
        engine=baseline.engine,
        observed=observed,
        verified_tag=baseline.verified_tag,
        verified_version=baseline.verified_version,
        status=status,
        warning=warning,
        features=features,
    )


def check_upstream_compatibility(
    engine: str,
    version_or_tag: str | None,
    *,
    emit_warning: bool = True,
) -> str | None:
    """Return the baseline drift warning and optionally log it."""
    warning_msg = assess_upstream_compatibility(engine, version_or_tag).warning
    if emit_warning and warning_msg is not None:
        logger.warning("%s", warning_msg)
    return warning_msg


__all__ = [
    "UPSTREAM_COMPAT_BASELINES",
    "X86SIM_NONBLOCKING_AOT_MIN_VERSION",
    "UpstreamBaseline",
    "UpstreamCompatStatus",
    "assess_upstream_compatibility",
    "check_upstream_compatibility",
    "get_upstream_baseline",
    "is_at_least_version",
    "normalize_version_tag",
    "supports_nonblocking_aot_install",
]

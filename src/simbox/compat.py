"""Upstream engine compatibility baselines and version-drift warnings."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass

logger = logging.getLogger("simbox.compat")

_TAG_PREFIX_RE = re.compile(r"^[vV](?=[0-9])")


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
        notes="Verified zero-VM Apple 27.2 Simulator CLI & JSON schema baseline.",
    ),
    "reims-vgpu": UpstreamBaseline(
        engine="reims-vgpu",
        repo="steelbrain/reims-vgpu",
        verified_tag="2026-12-07.abc5591",
        verified_version="2026-12-07.abc5591",
        notes="Verified reims-ctl, QEMU/QMP, and Ambrosia vmapple baseline.",
    ),
}

_ENGINE_ALIASES: dict[str, str] = {
    "x86sim": "x86sim",
    "native": "x86sim",
    "reims": "reims-vgpu",
    "reims-vgpu": "reims-vgpu",
}


def normalize_version_tag(raw: str | None) -> str | None:
    """Strip whitespace and leading 'v'/'V' before digits from a release tag/version."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    return _TAG_PREFIX_RE.sub("", cleaned)


def get_upstream_baseline(engine: str) -> UpstreamBaseline | None:
    """Return the verified UpstreamBaseline for an engine name or alias."""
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
    baseline, or ``None`` when matching or unknown.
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
    if emit_warning:
        logger.warning("%s", warning_msg)
    return warning_msg


__all__ = [
    "UPSTREAM_COMPAT_BASELINES",
    "UpstreamBaseline",
    "check_upstream_compatibility",
    "get_upstream_baseline",
    "normalize_version_tag",
]

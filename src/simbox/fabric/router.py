"""Policy & capability router and provenance audit logger for Simbox's Open Execution Fabric."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from simbox.errors import FabricError, PolicyViolationError
from simbox.fabric.models import (
    BackendKind,
    HardwareProvenance,
    NodeCapabilityManifest,
    NodeStatus,
    PolicyConfig,
    PolicyRule,
    ProvenanceRecord,
    RouteDecision,
    RouteRequirements,
    StepKind,
    enforce_mandatory_policy,
    is_apple_hardware_provenance,
)
from simbox.profiles import VmProfile, list_profiles

_AVAILABLE_NODE_STATUSES: frozenset[NodeStatus] = frozenset(
    {
        NodeStatus.READY,
        NodeStatus.DEGRADED,
    }
)

_LINUX_BACKENDS: frozenset[BackendKind] = frozenset(
    {
        BackendKind.LINUX_X86SIM,
        BackendKind.LINUX_KVM_VM,
    }
)

_APPLE_PREFERRED_STEPS: frozenset[StepKind] = frozenset(
    {
        StepKind.VERIFY,
        StepKind.XCTEST,
        StepKind.SIGN,
        StepKind.ARCHIVE,
        StepKind.RELEASE,
        StepKind.KMP_LINK,
        StepKind.XCODE_ASSET,
    }
)

_FAST_ZERO_VM_STEPS: frozenset[StepKind] = frozenset(
    {
        StepKind.DEV_RUN,
        StepKind.BOOT,
    }
)

_MAX_REASON_LENGTH = 512
_AUDIT_READ_CHUNK_BYTES = 65_536

_SIMRUNTIME_PREFIX = "com.apple.coresimulator.simruntime."
_BUILD_ID_PATTERN = r"[0-9]{1,3}[A-Za-z][0-9]{1,6}[A-Za-z]{0,2}"
_VERSION_PATTERN = r"[0-9]+(?:[.-][0-9]+){0,3}"
_DOTTED_VERSION_PATTERN = r"[0-9]+(?:\.[0-9]+){1,3}"
_APPLE_PLATFORM_PATTERN = r"ios|ipados|watchos|tvos|xros|visionos|macos"
_ANDROID_API_RE = re.compile(
    r"^(?:android(?:[ -]api)?|api)[ -]?([0-9]{1,3}(?:\.[0-9]{1,2})?)\Z",
    re.ASCII | re.IGNORECASE,
)
_BARE_ANDROID_API_RE = re.compile(r"^([0-9]{1,3}(?:\.[0-9]{1,2})?)\Z", re.ASCII)
_TART_MACOS_VERSION_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9])macos([-_.]*)(v?[0-9]+(?:[-_.]+[0-9]+)*[A-Za-z0-9]*(?:\.(?![A-Za-z0-9]))?)",
    re.ASCII | re.IGNORECASE,
)
_TART_MACOS_SUPPORTED_VERSION_RE = re.compile(
    r"^[0-9]{1,2}(?:\.[0-9]{1,2}){0,3}\Z",
    re.ASCII,
)
_TART_MACOS_CODENAME_TOKENS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?<![A-Za-z0-9])ventura(?![A-Za-z0-9])", re.ASCII | re.IGNORECASE), "macos-13"),
    (re.compile(r"(?<![A-Za-z0-9])sonoma(?![A-Za-z0-9])", re.ASCII | re.IGNORECASE), "macos-14"),
    (re.compile(r"(?<![A-Za-z0-9])sequoia(?![A-Za-z0-9])", re.ASCII | re.IGNORECASE), "macos-15"),
    (re.compile(r"(?<![A-Za-z0-9])tahoe(?![A-Za-z0-9])", re.ASCII | re.IGNORECASE), "macos-26"),
    (
        re.compile(
            r"(?<![A-Za-z0-9])golden[-_]?gate(?![A-Za-z0-9])",
            re.ASCII | re.IGNORECASE,
        ),
        "macos-27",
    ),
)
_PHYSICAL_OPT_IN_STEPS: frozenset[StepKind] = frozenset(
    {
        StepKind.BOOT,
        StepKind.DEV_RUN,
        StepKind.VERIFY,
        StepKind.SWEEP,
    }
)
_PHYSICAL_OPT_IN_LABELS: frozenset[str] = frozenset({"physical", "physical-ios", "physical-device"})

_SIMRUNTIME_SUFFIX_RE = re.compile(
    rf"^({_APPLE_PLATFORM_PATTERN})-({_VERSION_PATTERN})\Z",
    re.ASCII | re.IGNORECASE,
)
_PLATFORM_VERSION_RE = re.compile(
    rf"^({_APPLE_PLATFORM_PATTERN})[ -]({_VERSION_PATTERN})(?: ?\(({_BUILD_ID_PATTERN})\))?\Z",
    re.ASCII | re.IGNORECASE,
)
_PLATFORM_BUILD_RE = re.compile(
    rf"^({_APPLE_PLATFORM_PATTERN})(?:[ -]({_BUILD_ID_PATTERN})| ?\(({_BUILD_ID_PATTERN})\))\Z",
    re.ASCII | re.IGNORECASE,
)
_VERSION_WITH_BUILD_RE = re.compile(
    rf"^({_DOTTED_VERSION_PATTERN}) ?\(({_BUILD_ID_PATTERN})\)\Z",
    re.ASCII,
)
_PURE_VERSION_RE = re.compile(
    rf"^({_DOTTED_VERSION_PATTERN})\Z",
    re.ASCII,
)
_PURE_BUILD_RE = re.compile(
    rf"^({_BUILD_ID_PATTERN})\Z",
    re.ASCII,
)

_CANONICAL_PLATFORM_MAP: dict[str, str] = {
    "ios": "ios",
    "ipados": "ipados",
    "watchos": "watchos",
    "tvos": "tvos",
    "xros": "visionos",
    "visionos": "visionos",
    "macos": "macos",
    "android": "android",
}


@dataclass(frozen=True)
class ParsedRuntime:
    """Canonical structured representation of a parsed runtime token."""

    normalized: str
    platform: str | None = None
    version: str | None = None
    build: str | None = None


def _has_disallowed_runtime_chars(text: str) -> bool:
    for ch in text:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0xD800 <= code <= 0xDFFF:
            return True
    return False


def _normalize_platform(raw: str | None) -> str | None:
    if raw is None:
        return None
    if _has_disallowed_runtime_chars(raw):
        return None
    key = raw.strip(" ").lower()
    if not key:
        return None
    return _CANONICAL_PLATFORM_MAP.get(key, key)


def _platforms_compatible(required: str | None, advertised: str | None) -> bool:
    if required is None or advertised is None:
        return True
    if required == advertised:
        return True
    # Apple iPadOS simulators run on the iOS CoreSimulator runtime.
    return required == "ipados" and advertised == "ios"


def normalize_android_api_level(
    raw: str,
    *,
    allow_bare_number: bool = False,
) -> str | None:
    """Normalize Android API runtime selectors (``Android API 35``, ``api-36.1``, ``android-35``).

    Returns the canonical numeric API level string (e.g. ``"35"`` or ``"36.1"``) or ``None``.
    Bare numbers such as ``"35"`` or ``"36.1"`` are accepted ONLY when
    ``allow_bare_number=True`` (i.e. inside an explicit ``platform="android"`` context).
    """
    if not isinstance(raw, str) or not raw or _has_disallowed_runtime_chars(raw):
        return None
    cleaned = " ".join(part for part in raw.split(" ") if part)
    if not cleaned:
        return None
    match = _ANDROID_API_RE.match(cleaned)
    if match is None and allow_bare_number:
        match = _BARE_ANDROID_API_RE.match(cleaned)
    if match is None:
        return None
    raw_ver = match.group(1)
    if "." in raw_ver:
        major_s, minor_s = raw_ver.split(".", 1)
        major = int(major_s)
        minor = int(minor_s)
        if major <= 0:
            return None
        return f"{major}.{minor}"
    api_num = int(raw_ver)
    if api_num <= 0:
        return None
    return str(api_num)


def parse_runtime_token(raw: str) -> ParsedRuntime | None:
    """Parse a runtime token into canonical ``(platform, version, build)`` components.

    Returns ``None`` when ``raw`` is empty, whitespace-only, or contains disallowed
    control or surrogate characters.
    """
    if not isinstance(raw, str):
        raise FabricError(f"runtime token must be a str, got {type(raw).__name__}")
    if not raw or _has_disallowed_runtime_chars(raw):
        return None
    cleaned = " ".join(part for part in raw.split(" ") if part)
    if not cleaned:
        return None
    lower = cleaned.lower()

    if lower.startswith(_SIMRUNTIME_PREFIX):
        suffix = cleaned[len(_SIMRUNTIME_PREFIX) :]
        sim_match = _SIMRUNTIME_SUFFIX_RE.match(suffix)
        if sim_match is not None:
            return ParsedRuntime(
                normalized=lower,
                platform=_normalize_platform(sim_match.group(1)),
                version=sim_match.group(2).replace("-", "."),
                build=None,
            )

    android_api = normalize_android_api_level(cleaned, allow_bare_number=False)
    if android_api is not None:
        return ParsedRuntime(
            normalized=lower,
            platform="android",
            version=android_api,
            build=None,
        )
    if lower == "android" or lower.startswith(("android-", "android ")):
        return ParsedRuntime(
            normalized=lower,
            platform="android",
            version=None,
            build=None,
        )

    plat_ver_match = _PLATFORM_VERSION_RE.match(cleaned)
    if plat_ver_match is not None:
        build_raw = plat_ver_match.group(3)
        return ParsedRuntime(
            normalized=lower,
            platform=_normalize_platform(plat_ver_match.group(1)),
            version=plat_ver_match.group(2).replace("-", "."),
            build=build_raw.lower() if build_raw is not None else None,
        )

    plat_build_match = _PLATFORM_BUILD_RE.match(cleaned)
    if plat_build_match is not None:
        build_raw = plat_build_match.group(2) or plat_build_match.group(3)
        return ParsedRuntime(
            normalized=lower,
            platform=_normalize_platform(plat_build_match.group(1)),
            version=None,
            build=build_raw.lower() if build_raw is not None else None,
        )

    ver_build_match = _VERSION_WITH_BUILD_RE.match(cleaned)
    if ver_build_match is not None:
        return ParsedRuntime(
            normalized=lower,
            platform=None,
            version=ver_build_match.group(1),
            build=ver_build_match.group(2).lower(),
        )

    pure_ver_match = _PURE_VERSION_RE.match(cleaned)
    if pure_ver_match is not None:
        return ParsedRuntime(
            normalized=lower,
            platform=None,
            version=pure_ver_match.group(1),
            build=None,
        )

    pure_build_match = _PURE_BUILD_RE.match(cleaned)
    if pure_build_match is not None:
        return ParsedRuntime(
            normalized=lower,
            platform=None,
            version=None,
            build=pure_build_match.group(1).lower(),
        )

    return ParsedRuntime(normalized=lower)


def _unique_alias(*groups: set[str]) -> str | None:
    """Return a single unambiguous alias without copying large groups."""
    if any(len(group) > 1 for group in groups):
        return None
    values = set().union(*groups)
    return next(iter(values)) if len(values) == 1 else None


def _reconcile_advertised_runtimes(advertised: Sequence[str]) -> tuple[ParsedRuntime, ...]:
    """Reconcile advertised runtime aliases into complete runtime records before matching.

    Enriches partial aliases from unambiguous sibling metadata (keyed by ``build``
    and ``(platform, version)``) and drops any alias strictly subsumed by a richer
    record so bare build or version aliases cannot bypass platform/version isolation.
    """
    parsed: list[ParsedRuntime] = []
    for entry in advertised:
        if not isinstance(entry, str):
            continue
        rec = parse_runtime_token(entry)
        if rec is not None:
            parsed.append(rec)

    if len(parsed) <= 1:
        return tuple(parsed)

    platforms_by_build: dict[str, set[str]] = {}
    platforms_by_build_version: dict[tuple[str, str | None], set[str]] = {}
    versions_by_build_platform: dict[tuple[str, str | None], set[str]] = {}
    platforms_by_version: dict[str, set[str]] = {}
    builds_by_plat_ver: dict[tuple[str, str], set[str]] = {}

    for rec in parsed:
        if rec.build is not None and rec.platform is not None:
            platforms_by_build.setdefault(rec.build, set()).add(rec.platform)
            platforms_by_build_version.setdefault((rec.build, rec.version), set()).add(rec.platform)
        if rec.build is not None and rec.version is not None:
            versions_by_build_platform.setdefault((rec.build, rec.platform), set()).add(rec.version)
        if rec.version is not None and rec.platform is not None:
            platforms_by_version.setdefault(rec.version, set()).add(rec.platform)
            if rec.build is not None:
                builds_by_plat_ver.setdefault((rec.platform, rec.version), set()).add(rec.build)

    enriched: list[ParsedRuntime] = []
    for rec in parsed:
        plat = rec.platform
        ver = rec.version
        bld = rec.build

        if bld is not None:
            if plat is None:
                if ver is None:
                    plat = _unique_alias(platforms_by_build.get(bld, set()))
                else:
                    plat = _unique_alias(
                        platforms_by_build_version.get((bld, ver), set()),
                        platforms_by_build_version.get((bld, None), set()),
                    )
                if plat is None and bld in platforms_by_build:
                    continue  # An ambiguous build must not become a wildcard.
            if ver is None:
                versions = versions_by_build_platform.get((bld, plat), set())
                if plat is not None and platforms_by_build.get(bld, set()) <= {plat}:
                    ver = _unique_alias(
                        versions, versions_by_build_platform.get((bld, None), set())
                    )
                else:
                    ver = _unique_alias(versions)
        elif ver is not None:
            if plat is None:
                known_plats = platforms_by_version.get(ver)
                if known_plats is not None and len(known_plats) == 1:
                    plat = next(iter(known_plats))
            if plat is not None:
                known_builds = builds_by_plat_ver.get((plat, ver))
                if known_builds is not None and len(known_builds) == 1:
                    bld = next(iter(known_builds))

        if plat != rec.platform or ver != rec.version or bld != rec.build:
            enriched.append(
                ParsedRuntime(
                    normalized=rec.normalized,
                    platform=plat,
                    version=ver,
                    build=bld,
                )
            )
        else:
            enriched.append(rec)

    deduped: list[ParsedRuntime] = []
    seen_structured: set[tuple[str | None, str | None, str | None]] = set()
    seen_opaque: set[str] = set()
    for rec in enriched:
        if rec.version is None and rec.build is None:
            if rec.normalized in seen_opaque:
                continue
            seen_opaque.add(rec.normalized)
        else:
            key = (rec.platform, rec.version, rec.build)
            if key in seen_structured:
                continue
            seen_structured.add(key)
        deduped.append(rec)

    # With three fields each record has at most five weaker structured
    # projections. Index them once instead of comparing every pair of aliases.
    weaker: set[tuple[str | None, str | None, str | None]] = set()
    for p, v, b in seen_structured:
        if p is not None:
            weaker.add((None, v, b))
        if v is not None and b is not None:
            weaker.update(((p, v, None), (p, None, b), (None, v, None), (None, None, b)))
    return tuple(rec for rec in deduped if (rec.platform, rec.version, rec.build) not in weaker)


def _single_runtime_matches(
    req: ParsedRuntime,
    adv: ParsedRuntime,
    context_platform: str | None,
) -> bool:
    if context_platform is not None:
        if req.platform is not None and not _platforms_compatible(context_platform, req.platform):
            return False
        if adv.platform is not None and not _platforms_compatible(context_platform, adv.platform):
            return False
    if (
        req.platform is not None
        and adv.platform is not None
        and not _platforms_compatible(req.platform, adv.platform)
    ):
        return False

    if req.build is not None:
        if adv.build is None or req.build != adv.build:
            return False
        if req.version is not None:
            return adv.version is not None and req.version == adv.version
        return True

    if req.version is not None:
        return adv.version is not None and req.version == adv.version

    return adv.build is None and adv.version is None and req.normalized == adv.normalized


def runtime_matches(
    requested: str,
    advertised: Sequence[str],
    *,
    platform: str | None = None,
) -> bool:
    """Return True if ``requested`` canonically matches any runtime in ``advertised``.

    Reconciles sibling runtime aliases in ``advertised`` (e.g. pairing bare build
    tokens with richer display-name records) before matching so platform and version
    isolation cannot be bypassed. Supports case-insensitive exact matches for opaque
    identifiers, CoreSimulator identifiers
    (``com.apple.CoreSimulator.SimRuntime.iOS-27-2``), display names with
    parenthesized build IDs (``iOS 27.2 (24B8117)``), pure build IDs
    (``24B8117``), and version tokens (``27.2`` / ``iOS 27.2``) while failing closed
    when requested platform, version, or build constraints cannot be verified.
    """
    if not isinstance(requested, str):
        raise FabricError(f"requested must be a str, got {type(requested).__name__}")
    if isinstance(advertised, (str, bytes)) or not isinstance(advertised, Sequence):
        raise FabricError(
            f"advertised must be a sequence of strings, got {type(advertised).__name__}"
        )
    if platform is not None and not isinstance(platform, str):
        raise FabricError(f"platform must be a str or None, got {type(platform).__name__}")

    if not advertised:
        return False

    if platform is not None and _has_disallowed_runtime_chars(platform):
        return False

    req_parsed = parse_runtime_token(requested)
    if req_parsed is None:
        return False

    context_platform = _normalize_platform(platform)
    if context_platform == "android" and req_parsed.platform is None and req_parsed.build is None:
        bare_api = normalize_android_api_level(requested, allow_bare_number=True)
        if bare_api is not None:
            req_parsed = ParsedRuntime(
                normalized=req_parsed.normalized,
                platform="android",
                version=bare_api,
                build=None,
            )
    if (
        context_platform is not None
        and req_parsed.platform is not None
        and not _platforms_compatible(context_platform, req_parsed.platform)
    ):
        return False

    reconciled_advertised = _reconcile_advertised_runtimes(advertised)
    if context_platform == "android":
        android_reconciled: list[ParsedRuntime] = []
        for adv_parsed in reconciled_advertised:
            if adv_parsed.platform is None and adv_parsed.build is None:
                adv_bare_api = normalize_android_api_level(
                    adv_parsed.normalized,
                    allow_bare_number=True,
                )
                if adv_bare_api is not None:
                    android_reconciled.append(
                        ParsedRuntime(
                            normalized=adv_parsed.normalized,
                            platform="android",
                            version=adv_bare_api,
                            build=None,
                        )
                    )
                    continue
            android_reconciled.append(adv_parsed)
        reconciled_advertised = tuple(android_reconciled)
    return any(
        _single_runtime_matches(req_parsed, adv_parsed, context_platform)
        for adv_parsed in reconciled_advertised
    )


def _extract_tart_segment_versions(segment: str) -> list[str] | None:
    """Extract raw macOS version strings (e.g. ``'15.7.1'``, ``'26'``) from one OCI segment.

    Returns ``None`` when the segment contains an unreadable/unsupported ``macos-`` version
    candidate (e.g. five-component ``macos-26.2.1.2.3`` or ``macos-v26.2``) so callers fail
    closed instead of silently ignoring contradictory or malformed version evidence.
    """
    versions: list[str] = []
    for match in _TART_MACOS_VERSION_CANDIDATE_RE.finditer(segment):
        sep, raw_version = match.group(1), match.group(2)
        if len(sep) > 1 or _TART_MACOS_SUPPORTED_VERSION_RE.match(raw_version) is None:
            return None
        versions.append(raw_version)
    for pattern, version_token in _TART_MACOS_CODENAME_TOKENS:
        if pattern.search(segment) is not None:
            versions.append(version_token.removeprefix("macos-"))
    return versions


def _tart_versions_compatible(v1: str, v2: str) -> bool:
    """Return True if ``v1`` and ``v2`` agree or one is a dotted refinement of the other."""
    return v1 == v2 or v2.startswith(f"{v1}.") or v1.startswith(f"{v2}.")


def extract_tart_source_runtimes(source: str) -> tuple[str, ...]:
    """Extract canonical macOS runtime tokens evidenced by a Tart OCI ref or template name.

    Inspects only the final OCI path segment (ignoring registry/namespace segments) and
    separates the repository basename from any ``:tag``. Contradictory or unsupported
    ``macos-`` version evidence in either basename or tag fails closed with ``()``.
    """
    if not isinstance(source, str) or not source or _has_disallowed_runtime_chars(source):
        return ()
    final_segment = source.rsplit("/", 1)[-1].split("@", 1)[0]
    repo_name, has_tag, tag = final_segment.partition(":")
    repo_versions = _extract_tart_segment_versions(repo_name)
    if repo_versions is None:
        return ()
    versions = list(repo_versions)
    if has_tag and tag:
        tag_versions = _extract_tart_segment_versions(tag)
        if tag_versions is None:
            return ()
        versions.extend(tag_versions)
    if not versions:
        return ()
    for idx, v1 in enumerate(versions):
        for v2 in versions[idx + 1 :]:
            if not _tart_versions_compatible(v1, v2):
                return ()

    tokens: list[str] = []
    seen: set[str] = set()

    def _add(tok: str) -> None:
        key = tok.lower()
        if tok and key not in seen:
            seen.add(key)
            tokens.append(tok)

    # Emit more-specific versions first, then synthesized major-only host compatibility tokens.
    for version in sorted(
        set(versions),
        key=lambda v: (-v.count("."), v),
    ):
        _add(f"macos-{version}")
        if "." in version:
            major = version.split(".", 1)[0]
            _add(f"macos-{major}")
    return tuple(tokens)


def tart_source_satisfies_runtime(
    source: str,
    requested_runtime: str,
    advertised_runtimes: Sequence[str],
) -> bool:
    """Return True when a Tart OCI ``source`` proves ``requested_runtime`` on a compatible host.

    Allows a fresh Tart host advertising major OCI macOS runtimes (e.g. ``macos-26``) to route
    and locally bind a minor-version OCI source (e.g.
    ``registry.example/team/macos-26.2-base:stable`` with ``runtime='macos-26.2'``) while failing
    closed when the source lacks runtime evidence, disagrees with ``requested_runtime``, or
    targets a macOS major version the host does not support.
    """
    if not advertised_runtimes or not isinstance(source, str) or "/" not in source:
        return False
    source_runtimes = extract_tart_source_runtimes(source)
    if not source_runtimes:
        return False
    req_parsed = parse_runtime_token(requested_runtime)
    if req_parsed is None:
        return False
    if req_parsed.normalized == "macos":
        return runtime_matches("macos", advertised_runtimes, platform="macos")
    if not runtime_matches(requested_runtime, source_runtimes, platform="macos"):
        return False
    if runtime_matches(requested_runtime, advertised_runtimes, platform="macos"):
        return True
    if req_parsed.version is not None and "." in req_parsed.version:
        major_token = f"macos-{req_parsed.version.split('.', 1)[0]}"
        return runtime_matches(major_token, advertised_runtimes, platform="macos")
    return False


@dataclass(frozen=True)
class _NodeEvaluation:
    eligible: bool
    score: int
    reasons: tuple[str, ...]
    policy_rejected: bool = False
    policy_rejection_kind: str | None = None


def _truncate_reason(text: str) -> str:
    if len(text) <= _MAX_REASON_LENGTH:
        return text
    return text[: _MAX_REASON_LENGTH - 3] + "..."


def profile_runtime_tokens(profile: VmProfile) -> tuple[str, ...]:
    """Return canonical runtime tokens satisfied by ``profile``."""
    tokens: list[str] = [profile.name]
    version = profile.macos_version.strip()
    build = profile.macos_build.strip()
    if version:
        if build and build.lower() != "latest":
            tokens.append(f"macOS {version} ({build})")
        else:
            tokens.append(f"macOS {version}")
    return tuple(tokens)


def native_guest_arch(host_arch: str) -> str | None:
    return {"x86_64": "x86_64", "amd64": "x86_64", "arm64": "arm64", "aarch64": "arm64"}.get(
        host_arch.lower()
    )


def _supports_accelerator(node: NodeCapabilityManifest, req: RouteRequirements, label: str) -> bool:
    # A version/build may identify both ARM64 and hybrid x64. Without a
    # preset every possible guest must satisfy the requested accelerator.
    arches = {
        profile.arch.value
        for profile in list_profiles()
        if (req.source_preset is None or profile.name == req.source_preset)
        and (
            req.runtime is None
            or runtime_matches(req.runtime, profile_runtime_tokens(profile), platform="macos")
        )
    }
    if not arches or (
        label == "kvm" and (not node.kvm_available or arches != {native_guest_arch(node.host_arch)})
    ):
        return False
    return all(f"{label}-{arch}" in node.qemu_accelerators for arch in arches)


def _is_local_node(node: NodeCapabilityManifest) -> bool:
    normalized_labels = {label.strip().lower() for label in node.labels}
    if "remote" in normalized_labels:
        return False
    return "local" in normalized_labels or node.node_id.startswith("local-")


def _is_linux_node(node: NodeCapabilityManifest) -> bool:
    return node.backend in _LINUX_BACKENDS or node.host_os.lower() == "linux"


def _policy_rejection_hint(rejection_kinds: set[str], policy_rule: PolicyRule) -> str:
    if "apple_hardware_only" in rejection_kinds or policy_rule is PolicyRule.APPLE_HARDWARE_ONLY:
        if "local_only" in rejection_kinds:
            return (
                "Run on a local Mac node or relax the local-only step rule in [policy] in "
                "simbox.toml."
            )
        return (
            "Join a real Mac node via 'simbox join' or configure a [nodes.<name>] "
            "mac-native node in simbox.toml."
        )
    if "linux_only" in rejection_kinds or policy_rule is PolicyRule.LINUX_ONLY:
        return (
            "Ensure a Linux node (linux-x86sim or linux-kvm-vm) is available or adjust "
            "[policy] in simbox.toml."
        )
    if "local_only" in rejection_kinds or policy_rule is PolicyRule.LOCAL_ONLY:
        return "Ensure a local node is available or relax the local-only rule in [policy]."
    if "linux_emulation_disabled" in rejection_kinds or "linux_kvm_disabled" in rejection_kinds:
        return (
            "Enable the required Linux backend in [policy] (allow_linux_emulation / "
            "allow_linux_kvm) or add a compliant node in simbox.toml."
        )
    return "Review [policy] rules and available nodes in simbox.toml."


def _format_rejection_summary(rejected_nodes: Sequence[tuple[str, str]]) -> str:
    if not rejected_nodes:
        return "no candidate nodes were provided"
    return "; ".join(f"{node_id}: {reason}" for node_id, reason in rejected_nodes)


class PolicyRouter:
    """Fail-closed policy and capability router for execution fabric steps.

    Effective policy rule precedence for a step (strictest/fail-closed wins):
      1. Explicit ``PolicyRule.DENY`` (either on the step rule or ``default_rule``)
         -> ``PolicyRule.DENY``.
      2. Mandatory or user-configured Apple step ->
         ``PolicyRule.APPLE_HARDWARE_ONLY`` (cannot be weakened by ``ANY`` or
         ``LINUX_ONLY``; if ``LOCAL_ONLY`` also applies to the step, both local
         placement and genuine Apple hardware are enforced).
      3. Explicit ``policy.step_rules`` entry for the step.
      4. ``policy.default_rule``.
    """

    def __init__(self, policy: PolicyConfig | None = None) -> None:
        policy = enforce_mandatory_policy(policy)
        self._policy = policy
        self._step_rules: dict[StepKind, PolicyRule] = dict(policy.step_rules)
        self._apple_required_steps: frozenset[StepKind] = frozenset(
            policy.require_apple_hardware_for
        )

    @property
    def policy(self) -> PolicyConfig:
        """Return the immutable policy configuration enforced by this router."""
        return self._policy

    def effective_policy_rule(self, step: StepKind) -> PolicyRule:
        """Resolve the fail-closed effective :class:`PolicyRule` for ``step``."""
        if not isinstance(step, StepKind):
            raise FabricError(f"step must be a StepKind, got {type(step).__name__}")
        explicit_rule = self._step_rules.get(step)
        if explicit_rule is PolicyRule.DENY or self._policy.default_rule is PolicyRule.DENY:
            return PolicyRule.DENY
        if step in self._apple_required_steps:
            return PolicyRule.APPLE_HARDWARE_ONLY
        if explicit_rule is not None:
            return explicit_rule
        return self._policy.default_rule

    def _also_requires_local(self, step: StepKind, effective_rule: PolicyRule) -> bool:
        """Return True when an Apple-hardware-only step is additionally constrained to local."""
        if effective_rule is not PolicyRule.APPLE_HARDWARE_ONLY:
            return False
        explicit_rule = self._step_rules.get(step)
        if explicit_rule is PolicyRule.LOCAL_ONLY:
            return True
        return explicit_rule is None and self._policy.default_rule is PolicyRule.LOCAL_ONLY

    def _evaluate_node_detailed(
        self,
        node: NodeCapabilityManifest,
        requirements: RouteRequirements,
    ) -> _NodeEvaluation:
        if not isinstance(node, NodeCapabilityManifest):
            raise FabricError(f"node must be a NodeCapabilityManifest, got {type(node).__name__}")
        if not isinstance(requirements, RouteRequirements):
            raise FabricError(
                f"requirements must be a RouteRequirements, got {type(requirements).__name__}"
            )

        policy_rule = self.effective_policy_rule(requirements.step)

        # 1. Explicit policy DENY
        if policy_rule is PolicyRule.DENY:
            return _NodeEvaluation(
                eligible=False,
                score=0,
                reasons=(
                    _truncate_reason(
                        f"policy violation: step '{requirements.step.value}' is denied by policy"
                    ),
                ),
                policy_rejected=True,
                policy_rejection_kind="deny",
            )

        # 2. Caller exclusion list
        if node.node_id in requirements.exclude_nodes:
            return _NodeEvaluation(
                eligible=False,
                score=0,
                reasons=(_truncate_reason(f"node '{node.node_id}' excluded by caller"),),
            )

        # 3. Node health/readiness status
        if node.status not in _AVAILABLE_NODE_STATUSES:
            return _NodeEvaluation(
                eligible=False,
                score=0,
                reasons=(
                    _truncate_reason(
                        f"node '{node.node_id}' is unavailable (status={node.status.value})"
                    ),
                ),
            )

        # 4. Policy provenance & placement checks
        if policy_rule is PolicyRule.APPLE_HARDWARE_ONLY:
            if not is_apple_hardware_provenance(node.provenance):
                return _NodeEvaluation(
                    eligible=False,
                    score=0,
                    reasons=(
                        _truncate_reason(
                            f"policy violation: step '{requirements.step.value}' requires genuine "
                            f"Apple hardware (apple-hardware-only), but node '{node.node_id}' "
                            f"has provenance '{node.provenance.value}' "
                            f"(backend '{node.backend.value}')"
                        ),
                    ),
                    policy_rejected=True,
                    policy_rejection_kind="apple_hardware_only",
                )
            if self._also_requires_local(requirements.step, policy_rule) and not _is_local_node(
                node
            ):
                return _NodeEvaluation(
                    eligible=False,
                    score=0,
                    reasons=(
                        _truncate_reason(
                            f"policy violation: step '{requirements.step.value}' requires a local "
                            f"Apple-hardware node, but node '{node.node_id}' is not local"
                        ),
                    ),
                    policy_rejected=True,
                    policy_rejection_kind="local_only",
                )
        elif policy_rule is PolicyRule.LINUX_ONLY:
            if not _is_linux_node(node):
                return _NodeEvaluation(
                    eligible=False,
                    score=0,
                    reasons=(
                        _truncate_reason(
                            f"policy violation: step '{requirements.step.value}' requires a Linux "
                            f"node (linux-only), but node '{node.node_id}' uses backend "
                            f"'{node.backend.value}' on '{node.host_os}'"
                        ),
                    ),
                    policy_rejected=True,
                    policy_rejection_kind="linux_only",
                )
        elif policy_rule is PolicyRule.LOCAL_ONLY and not _is_local_node(node):
            return _NodeEvaluation(
                eligible=False,
                score=0,
                reasons=(
                    _truncate_reason(
                        f"policy violation: step '{requirements.step.value}' requires a local "
                        f"node (local-only), but node '{node.node_id}' is not local"
                    ),
                ),
                policy_rejected=True,
                policy_rejection_kind="local_only",
            )

        if not self._policy.allow_linux_emulation and (
            node.provenance is HardwareProvenance.LINUX_EMULATED
            or node.backend is BackendKind.LINUX_X86SIM
        ):
            return _NodeEvaluation(
                eligible=False,
                score=0,
                reasons=(
                    _truncate_reason(
                        f"policy violation: Linux emulation (x86sim) is disabled by policy "
                        f"(allow_linux_emulation=false) for node '{node.node_id}'"
                    ),
                ),
                policy_rejected=True,
                policy_rejection_kind="linux_emulation_disabled",
            )

        if not self._policy.allow_linux_kvm and (
            node.provenance is HardwareProvenance.LINUX_KVM
            or node.backend is BackendKind.LINUX_KVM_VM
        ):
            return _NodeEvaluation(
                eligible=False,
                score=0,
                reasons=(
                    _truncate_reason(
                        f"policy violation: Linux KVM VMs are disabled by policy "
                        f"(allow_linux_kvm=false) for node '{node.node_id}'"
                    ),
                ),
                policy_rejected=True,
                policy_rejection_kind="linux_kvm_disabled",
            )

        # 5. Capability & explicit backend placement checks
        if requirements.required_backends and node.backend not in requirements.required_backends:
            allowed = ", ".join(b.value for b in requirements.required_backends)
            return _NodeEvaluation(
                eligible=False,
                score=0,
                reasons=(
                    _truncate_reason(
                        f"node '{node.node_id}' uses backend '{node.backend.value}', "
                        f"requires one of: {allowed}"
                    ),
                ),
            )

        if node.backend is BackendKind.PHYSICAL_IOS and requirements.step in _PHYSICAL_OPT_IN_STEPS:
            req_labels_lower = {lbl.strip().lower() for lbl in requirements.required_labels}
            explicit_physical = (
                BackendKind.PHYSICAL_IOS in requirements.required_backends
                or BackendKind.PHYSICAL_IOS in requirements.preferred_backends
                or bool(req_labels_lower & _PHYSICAL_OPT_IN_LABELS)
            )
            if not explicit_physical:
                return _NodeEvaluation(
                    eligible=False,
                    score=0,
                    reasons=(
                        _truncate_reason(
                            f"node '{node.node_id}' is a physical-ios device and requires "
                            "explicit physical-device placement (set backend='physical-ios' "
                            "or require label 'physical-ios')"
                        ),
                    ),
                )

        if not node.supported_steps:
            return _NodeEvaluation(
                eligible=False,
                score=0,
                reasons=(_truncate_reason(f"node '{node.node_id}' advertises no supported steps"),),
            )
        if requirements.step not in node.supported_steps:
            return _NodeEvaluation(
                eligible=False,
                score=0,
                reasons=(
                    _truncate_reason(
                        f"node '{node.node_id}' does not support step '{requirements.step.value}'"
                    ),
                ),
            )

        if requirements.platform is not None and (
            requirements.platform not in node.supported_platforms
            # macOS is a native Xcode build target, never a simulator runtime.
            or (
                node.backend is BackendKind.MAC_NATIVE
                and requirements.platform == "macos"
                and requirements.step is StepKind.BOOT
            )
        ):
            return _NodeEvaluation(
                eligible=False,
                score=0,
                reasons=(
                    _truncate_reason(
                        f"node '{node.node_id}' does not support platform '{requirements.platform}'"
                    ),
                ),
            )

        runtime_matched = False
        if requirements.runtime is not None:
            if not node.supported_runtimes:
                return _NodeEvaluation(
                    eligible=False,
                    score=0,
                    reasons=(
                        _truncate_reason(
                            f"node '{node.node_id}' advertises no installed runtimes "
                            f"for requested runtime '{requirements.runtime}'"
                        ),
                    ),
                )
            if (
                node.backend is BackendKind.MAC_TART_VM
                and requirements.source_preset is not None
                and "/" in requirements.source_preset
            ):
                runtime_matched = tart_source_satisfies_runtime(
                    requirements.source_preset,
                    requirements.runtime,
                    node.supported_runtimes,
                )
            else:
                runtime_matched = runtime_matches(
                    requirements.runtime,
                    node.supported_runtimes,
                    platform=requirements.platform,
                )
            if not runtime_matched:
                return _NodeEvaluation(
                    eligible=False,
                    score=0,
                    reasons=(
                        _truncate_reason(
                            f"node '{node.node_id}' does not support runtime "
                            f"'{requirements.runtime}'"
                        ),
                    ),
                )

        if requirements.required_arch is not None and node.host_arch != requirements.required_arch:
            return _NodeEvaluation(
                eligible=False,
                score=0,
                reasons=(
                    _truncate_reason(
                        f"node '{node.node_id}' has arch '{node.host_arch}', "
                        f"requires '{requirements.required_arch}'"
                    ),
                ),
            )

        if requirements.require_gpu and not node.gpu_available:
            return _NodeEvaluation(
                eligible=False,
                score=0,
                reasons=(
                    _truncate_reason(
                        f"node '{node.node_id}' does not have GPU acceleration available"
                    ),
                ),
            )

        if requirements.required_labels:
            node_labels = set(node.labels)
            if node.backend is BackendKind.LINUX_KVM_VM:
                for label in requirements.required_labels:
                    if (
                        label in {"kvm", "tcg"}
                        and label in node_labels
                        and not _supports_accelerator(node, requirements, label)
                    ):
                        return _NodeEvaluation(
                            eligible=False,
                            score=0,
                            reasons=(
                                _truncate_reason(
                                    f"node '{node.node_id}' lacks verified {label} support "
                                    "for the requested guest architecture"
                                ),
                            ),
                        )
            missing_labels = [
                label for label in requirements.required_labels if label not in node_labels
            ]
            if missing_labels:
                missing_str = ", ".join(missing_labels)
                return _NodeEvaluation(
                    eligible=False,
                    score=0,
                    reasons=(
                        _truncate_reason(
                            f"node '{node.node_id}' is missing required labels: {missing_str}"
                        ),
                    ),
                )

        # Eligible node: compute deterministic preference score.
        reasons: list[str] = []
        if node.status is NodeStatus.READY:
            score = 100
            reasons.append("status=ready (+100)")
        else:
            score = 50
            reasons.append("status=degraded (+50)")

        if node.backend in requirements.preferred_backends:
            idx = requirements.preferred_backends.index(node.backend)
            backend_bonus = max(10, 60 - idx * 10)
            score += backend_bonus
            reasons.append(
                f"preferred backend '{node.backend.value}' rank #{idx + 1} (+{backend_bonus})"
            )

        if requirements.step in _APPLE_PREFERRED_STEPS and is_apple_hardware_provenance(
            node.provenance
        ):
            score += 25
            reasons.append(f"apple-hardware provenance for '{requirements.step.value}' (+25)")
        elif (
            requirements.step in _FAST_ZERO_VM_STEPS
            and node.backend is BackendKind.LINUX_X86SIM
            and _is_local_node(node)
        ):
            score += 20
            reasons.append(f"fast local zero-VM backend for '{requirements.step.value}' (+20)")

        if node.gpu_available:
            score += 15
            reasons.append("gpu acceleration available (+15)")

        if runtime_matched and requirements.runtime is not None:
            score += 15
            reasons.append(f"runtime match '{requirements.runtime}' (+15)")

        if "local" in {label.strip().lower() for label in node.labels} and _is_local_node(node):
            score += 10
            reasons.append("local affinity label (+10)")

        cpu_bonus = min(node.cpu_cores, 32)
        mem_known = node.memory_gb > 0.0
        mem_bonus = int(min(node.memory_gb, 64.0)) // 4 if mem_known else 0
        resource_bonus = cpu_bonus + mem_bonus
        if resource_bonus > 0:
            score += resource_bonus
            mem_desc = f"{node.memory_gb:.1f}GB" if mem_known else "unknown"
            reasons.append(f"resources cpu={node.cpu_cores} mem={mem_desc} (+{resource_bonus})")

        return _NodeEvaluation(
            eligible=True,
            score=score,
            reasons=tuple(_truncate_reason(r) for r in reasons),
        )

    def evaluate_node(
        self,
        node: NodeCapabilityManifest,
        requirements: RouteRequirements,
    ) -> tuple[bool, int, tuple[str, ...]]:
        """Evaluate whether ``node`` satisfies policy and capability ``requirements``.

        Returns ``(eligible, score, reasons)``. Ineligible nodes always return
        ``(False, 0, (reason,))``.
        """
        evaluation = self._evaluate_node_detailed(node, requirements)
        return evaluation.eligible, evaluation.score, evaluation.reasons

    def rank_nodes(
        self, nodes: Sequence[NodeCapabilityManifest], requirements: RouteRequirements
    ) -> tuple[NodeCapabilityManifest, ...]:
        """Score a snapshot once for multi-worker placement."""
        eligible, _ = self._rank(nodes, requirements)
        return tuple(node for node, _evaluation in eligible)

    def select_node(
        self,
        nodes: Sequence[NodeCapabilityManifest],
        requirements: RouteRequirements,
        *,
        artifact_id: str | None = None,
    ) -> RouteDecision:
        """Select the highest-scoring compliant node for ``requirements``.

        Raises :class:`PolicyViolationError` when the step is denied by policy or
        when no eligible node exists and at least one candidate was rejected for a
        policy/provenance violation. Raises :class:`FabricError` when no candidate
        node is available or satisfies capability requirements.
        """
        eligible, rejected_nodes = self._rank(nodes, requirements)
        policy_rule = self.effective_policy_rule(requirements.step)
        winner_node, winner_eval = eligible[0]

        recorded_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        provenance = ProvenanceRecord(
            step=requirements.step,
            node_id=winner_node.node_id,
            backend=winner_node.backend,
            provenance=winner_node.provenance,
            policy_rule_applied=policy_rule,
            compliant=True,
            artifact_id=artifact_id,
            recorded_at=recorded_at,
            host_os=winner_node.host_os,
            host_arch=winner_node.host_arch,
            engine_version=winner_node.engine_version,
            xcode_version=winner_node.xcode_version,
        )

        return RouteDecision(
            selected_node=winner_node,
            policy_rule=policy_rule,
            score=winner_eval.score,
            reasons=winner_eval.reasons,
            rejected_nodes=tuple(rejected_nodes),
            provenance=provenance,
        )

    def _rank(
        self,
        nodes: Sequence[NodeCapabilityManifest],
        requirements: RouteRequirements,
    ) -> tuple[list[tuple[NodeCapabilityManifest, _NodeEvaluation]], list[tuple[str, str]]]:
        if not isinstance(requirements, RouteRequirements):
            raise FabricError(
                f"requirements must be a RouteRequirements, got {type(requirements).__name__}"
            )

        policy_rule = self.effective_policy_rule(requirements.step)
        if policy_rule is PolicyRule.DENY:
            raise PolicyViolationError(
                f"Step '{requirements.step.value}' is denied by policy.",
                hint="Update [policy] in simbox.toml to permit this step if execution is intended.",
            )

        eligible: list[tuple[NodeCapabilityManifest, _NodeEvaluation]] = []
        rejected_nodes: list[tuple[str, str]] = []
        policy_rejection_kinds: set[str] = set()

        for node in nodes:
            evaluation = self._evaluate_node_detailed(node, requirements)
            if evaluation.eligible:
                eligible.append((node, evaluation))
            else:
                reason = evaluation.reasons[0] if evaluation.reasons else "ineligible"
                rejected_nodes.append((node.node_id, reason))
                if evaluation.policy_rejected and evaluation.policy_rejection_kind is not None:
                    policy_rejection_kinds.add(evaluation.policy_rejection_kind)

        if not eligible:
            summary = _format_rejection_summary(rejected_nodes)
            if policy_rejection_kinds:
                raise PolicyViolationError(
                    f"No compliant node available for step '{requirements.step.value}' "
                    f"(policy={policy_rule.value}): {summary}",
                    hint=_policy_rejection_hint(policy_rejection_kinds, policy_rule),
                )
            hint = (
                _policy_rejection_hint(set(), policy_rule)
                if policy_rule is not PolicyRule.ANY
                else "Ensure at least one ready node matches the required capabilities."
            )
            raise FabricError(
                f"No eligible node available for step '{requirements.step.value}': {summary}",
                hint=hint,
            )

        eligible.sort(key=lambda item: (-item[1].score, item[0].node_id))
        return eligible, rejected_nodes

    def explain_route(
        self,
        nodes: Sequence[NodeCapabilityManifest],
        requirements: RouteRequirements,
        *,
        artifact_id: str | None = None,
    ) -> dict[str, Any]:
        """Return a non-raising diagnostic explanation of routing for ``requirements``."""
        if not isinstance(requirements, RouteRequirements):
            raise FabricError(
                f"requirements must be a RouteRequirements, got {type(requirements).__name__}"
            )

        policy_rule = self.effective_policy_rule(requirements.step)
        try:
            decision = self.select_node(nodes, requirements, artifact_id=artifact_id)
        except (PolicyViolationError, FabricError) as exc:
            rejected_rows: list[list[str]] = []
            for node in nodes:
                eligible, _score, reasons = self.evaluate_node(node, requirements)
                if not eligible:
                    rejected_rows.append([node.node_id, reasons[0] if reasons else "ineligible"])
            return {
                "policy_rule": policy_rule.value,
                "matched": False,
                "selected_node_id": None,
                "score": 0,
                "reasons": [],
                "rejected_nodes": rejected_rows,
                "provenance": None,
                "error": exc.message,
                "error_type": type(exc).__name__,
                "hint": exc.hint,
            }

        return {
            "policy_rule": decision.policy_rule.value,
            "matched": True,
            "selected_node_id": decision.selected_node.node_id,
            "score": decision.score,
            "reasons": list(decision.reasons),
            "rejected_nodes": [[node_id, reason] for node_id, reason in decision.rejected_nodes],
            "provenance": decision.provenance.to_dict(),
        }


def route_step(
    policy: PolicyConfig,
    nodes: Sequence[NodeCapabilityManifest],
    requirements: RouteRequirements,
    *,
    artifact_id: str | None = None,
) -> RouteDecision:
    """Convenience helper to route ``requirements`` across ``nodes`` under ``policy``."""
    return PolicyRouter(policy).select_node(nodes, requirements, artifact_id=artifact_id)


def _validate_audit_path(log_path: Path) -> Path:
    if not isinstance(log_path, Path):
        raise FabricError(f"log_path must be a Path, got {type(log_path).__name__}")
    raw = str(log_path)
    if not raw:
        raise FabricError("Provenance audit log path must not be empty")
    for ch in raw:
        code = ord(ch)
        if code < 0x20 or code == 0x7F or 0xD800 <= code <= 0xDFFF:
            raise FabricError(
                "Provenance audit log path must not contain control or surrogate characters"
            )
    return log_path


def _ensure_private_parent_dir(parent: Path) -> None:
    missing: list[Path] = []
    cur = parent
    while not cur.exists():
        missing.append(cur)
        next_parent = cur.parent
        if next_parent == cur:
            break
        cur = next_parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    written = 0
    total = len(view)
    while written < total:
        chunk = os.write(fd, view[written:])
        if chunk <= 0:
            raise OSError(errno.EIO, "Short write while appending provenance audit record")
        written += chunk


def _truncate_incomplete_trailing_line(fd: int) -> None:
    """Discard any unterminated trailing fragment left by an abrupt crash.

    Must be called while holding the exclusive ``fcntl.flock`` lock on ``fd``.
    """
    file_size = os.lseek(fd, 0, os.SEEK_END)
    if file_size <= 0:
        return
    os.lseek(fd, file_size - 1, os.SEEK_SET)
    if os.read(fd, 1) == b"\n":
        return

    os.lseek(fd, 0, os.SEEK_SET)
    offset = 0
    last_newline_end = 0
    while True:
        chunk = os.read(fd, _AUDIT_READ_CHUNK_BYTES)
        if not chunk:
            break
        nl = chunk.rfind(b"\n")
        if nl != -1:
            last_newline_end = offset + nl + 1
        offset += len(chunk)
    os.ftruncate(fd, last_newline_end)


@dataclass
class _AuditIndex:
    # A bounded negative cache. A possible hit still needs an exact JSONL
    # comparison. No hash or cached state can suppress an actual receipt.
    bits: bytearray
    stamp: tuple[int, int, int] | None = None

    def contains_or_add(self, digest: bytes) -> bool:
        present = True
        for pos in (0, 4, 8, 12):
            bit = int.from_bytes(digest[pos : pos + 4]) % (8 * len(self.bits))
            byte, shift = divmod(bit, 8)
            mask = 1 << shift
            present &= bool(self.bits[byte] & mask)
            self.bits[byte] |= mask
        return present

    def refresh(self, fd: int) -> None:
        stat_result = os.fstat(fd)
        stamp = (stat_result.st_size, stat_result.st_mtime_ns, stat_result.st_ctime_ns)
        if stamp == self.stamp:
            return
        self.stamp = None
        self.bits = bytearray(len(self.bits))
        if not stat_result.st_size:
            self.stamp = stamp
            return
        os.lseek(fd, 0, os.SEEK_SET)
        current = hashlib.sha256()
        while chunk := os.read(fd, _AUDIT_READ_CHUNK_BYTES):
            start = 0
            while (end := chunk.find(b"\n", start)) != -1:
                current.update(chunk[start:end])
                self.contains_or_add(current.digest())
                current = hashlib.sha256()
                start = end + 1
            current.update(chunk[start:])
        self.stamp = stamp

    def appended(self, fd: int) -> None:
        st = os.fstat(fd)
        self.stamp = st.st_size, st.st_mtime_ns, st.st_ctime_ns


@lru_cache(maxsize=4)
def _audit_index(device: int, inode: int) -> _AuditIndex:
    """Access only under the exclusive lock on this log inode."""
    return _AuditIndex(bytearray(1024 * 1024))


def _audit_log_contains_line(fd: int, target_line: bytes) -> bool:
    """Return True if ``target_line`` already exists as a complete JSONL line in ``fd``.

    Streams the file from offset 0 in fixed 64 KiB chunks while capping per-line
    buffering at ``len(target_line)`` so arbitrarily large files or lines never
    cause unbounded memory growth.
    """
    os.lseek(fd, 0, os.SEEK_SET)
    target_len = len(target_line)
    pending = bytearray()
    oversized = False

    while True:
        chunk = os.read(fd, _AUDIT_READ_CHUNK_BYTES)
        if not chunk:
            break
        start = 0
        chunk_len = len(chunk)
        while start < chunk_len:
            nl = chunk.find(b"\n", start)
            if nl == -1:
                if not oversized:
                    seg_len = chunk_len - start
                    if len(pending) + seg_len > target_len:
                        pending.clear()
                        oversized = True
                    else:
                        pending.extend(chunk[start:])
                break

            if not oversized and len(pending) + (nl - start) == target_len:
                if not pending:
                    if chunk[start:nl] == target_line:
                        return True
                else:
                    pending.extend(chunk[start:nl])
                    if pending == target_line:
                        return True
            pending.clear()
            oversized = False
            start = nl + 1

    return False


def _fsync_dir_best_effort(directory: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    try:
        dir_fd = os.open(directory, flags)
    except OSError:
        return
    try:
        os.fsync(dir_fd)
    except OSError:
        pass
    finally:
        os.close(dir_fd)


def append_provenance_audit(log_path: Path, record: ProvenanceRecord) -> None:
    """Safely append a :class:`ProvenanceRecord` as a strict JSON line.

    Enforces ``0o700`` on newly created parent directories, rejects symlinks via
    ``O_NOFOLLOW``, enforces ``0o600`` regular-file permissions, serializes with
    ``allow_nan=False``, coordinates concurrent appends with ``fcntl.flock`` and
    ``os.fsync``, heals incomplete trailing fragments left by abrupt crashes,
    rolls back torn writes on interruption or I/O failure, and deduplicates
    exact retries after post-write failures.
    """
    target = _validate_audit_path(log_path)
    if not isinstance(record, ProvenanceRecord):
        raise FabricError(f"record must be a ProvenanceRecord, got {type(record).__name__}")

    try:
        serialized = json.dumps(
            record.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise FabricError(f"Failed to serialize provenance record: {exc}") from exc
    target_line = serialized.encode("utf-8")
    payload_bytes = target_line + b"\n"

    try:
        _ensure_private_parent_dir(target.parent)
    except OSError as exc:
        raise FabricError(
            f"Failed to create provenance audit directory '{target.parent}': {exc}"
        ) from exc

    existed_before = os.path.lexists(target)
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_CLOEXEC", 0)
    )

    try:
        fd = os.open(target, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise FabricError(
                f"Refusing to append provenance audit log through symlink: {target}",
                hint="Use a regular non-symlink file path for the provenance audit log.",
            ) from exc
        raise FabricError(f"Failed to open provenance audit log '{target}': {exc}") from exc

    already_present = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FabricError(
                f"Provenance audit log path is not a regular file: {target}",
                hint="Point the provenance audit log to a regular file path.",
            )
        if stat.S_IMODE(st.st_mode) != 0o600:
            os.fchmod(fd, 0o600)

        fcntl.flock(fd, fcntl.LOCK_EX)
        try:
            _truncate_incomplete_trailing_line(fd)
            index = _audit_index(st.st_dev, st.st_ino)
            index.refresh(fd)
            already_present = index.contains_or_add(
                hashlib.sha256(target_line).digest()
            ) and _audit_log_contains_line(fd, target_line)
            if not already_present:
                end_offset = os.lseek(fd, 0, os.SEEK_END)
                try:
                    _write_all(fd, payload_bytes)
                    index.appended(fd)
                except BaseException:
                    with contextlib.suppress(OSError):
                        os.ftruncate(fd, end_offset)
                    raise
            os.fsync(fd)
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
    except FabricError:
        raise
    except OSError as exc:
        raise FabricError(f"Failed to append provenance audit log '{target}': {exc}") from exc
    finally:
        os.close(fd)

    if not existed_before or already_present:
        _fsync_dir_best_effort(target.parent)


__all__ = [
    "ParsedRuntime",
    "PolicyRouter",
    "append_provenance_audit",
    "extract_tart_source_runtimes",
    "normalize_android_api_level",
    "parse_runtime_token",
    "route_step",
    "runtime_matches",
    "tart_source_satisfies_runtime",
]

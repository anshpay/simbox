"""Credential scrubbing shared by driver diagnostics, state and trace serialization."""

from __future__ import annotations

import re

from simbox.errors import FabricError

REDACTED_PLACEHOLDER = "[REDACTED]"

# Whole words of a normalized (lowercase, underscore-separated) key that mark it as a credential.
_SENSITIVE_WORDS_RE = re.compile(
    r"(?:^|_)(?:tokens?|secrets?|passwords?|passwd|apikey|authorization|cookies?|credentials?|jwt"
    r"|access_key|session_key|api_keys?|private_keys?)(?:_|$)"
)

_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,15}://)([^/\s@\"'<>]+)@")
_URL_QUERY_PARAM_RE = re.compile(r"([?&])([A-Za-z0-9_.-]{1,64})=([^&#\s\"'<>]*)")
_AUTH_SCHEMES = ("bearer", "mesh", "worker", "basic")
_AUTH_SCHEME_RE = re.compile(
    r"\b(Bearer|Mesh|Worker|Basic)([ \t]+)(?:\[REDACTED\]|[^\s\"'`,;})\]]+)",
    re.IGNORECASE,
)
_FREEFORM_AUTH_SCHEME_RE = re.compile(
    r"\b(?:"
    r"(Bearer)([ \t]+)(?!-)(?:\[REDACTED\]|[^\s\"'`,;})\]]+)"
    r"|(Mesh|Worker|Basic)([ \t]+)(?!-)(?:"
    r"\[REDACTED\]"
    r"|(?=[^\s\"'`,;})\]]*[0-9_=\-./:+])[^\s\"'`,;})\]]+"
    r"|(?-i:(?=[^\s\"'`,;})\]]*[A-Z])(?=[^\s\"'`,;})\]]*[a-z]))[^\s\"'`,;})\]]{8,}"
    r"))",
    re.IGNORECASE,
)
_QUOTED_HEADER_RE = re.compile(
    r'"(?P<dh>Authorization|Cookie|Set-Cookie)(?P<ds>[ \t]*:)(?P<dv>(?:\\.|[^"\\\r\n])+)"'
    r"|'(?P<sh>Authorization|Cookie|Set-Cookie)(?P<ss>[ \t]*:)(?P<sv>[^'\r\n]+)'",
    re.IGNORECASE,
)
_CLI_QUOTED_EQ_FLAG_RE = re.compile(
    r'"(?P<df>--[A-Za-z0-9][A-Za-z0-9_-]{0,63}=)(?P<dv>(?:\\.|[^"\\\r\n])*)"'
    r"|'(?P<sf>--[A-Za-z0-9][A-Za-z0-9_-]{0,63}=)(?P<sv>[^'\r\n]*)'"
)
_TOML_WS = r"(?>(?:[ \t\r\n]+|#[^\r\n]*)*)"
_CLI_QUOTED_PAIR_RE = re.compile(
    r"""(?P<fq>["'])(?P<flag>--[A-Za-z0-9][A-Za-z0-9_-]{0,63})(?P=fq)"""
    rf"""(?P<sep>{_TOML_WS},{_TOML_WS})"""
    r"""(?P<val>\"\"\"(?:[^\"]|\"(?!\"\"))*\"\"\"|'''(?:[^']|'(?!''))*'''|"""
    r"""\"(?:\\.|[^\"\\\r\n])*\"|'[^'\r\n]*')"""
)
_CLI_SPACE_FLAG_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?P<flag>--[A-Za-z0-9][A-Za-z0-9_-]{0,63})[ \t]+"
    r"(?P<val>\"(?:\\.|[^\"\\\r\n])*\"|'[^'\r\n]*'|\[REDACTED\]|[^\s\"'`,;})\]]+)"
)
_KEY_RE = re.compile(
    r"(?P<prefix>(?<![A-Za-z0-9_.-])(?:--)?(?:\"|')?)"
    r"(?P<key>[A-Za-z_][A-Za-z0-9_.-]{0,63})"
    r"(?P<kquote>\"|')?"
    r"(?P<sep>\s*[:=]\s*)"
)
_VALUE_RE = re.compile(
    r"(?P<val>\[REDACTED\]|"
    r"\"\"\"(?:[^\"]|\"(?!\"\"))*\"\"\"|'''(?:[^']|'(?!''))*'''|"
    r"\"(?:\\.|[^\"\\])*\"|'[^']*'|[^\s\"'&#,;})\]]+)"
)
_HEADER_LINE_RE = re.compile(
    r"(?m)^([ \t]*)(Authorization|Cookie|Set-Cookie)([ \t]*:[ \t]*)([^\r\n]+)(\r?)$",
    re.IGNORECASE,
)
_TOKEN_RE = re.compile(r"\b(?:(?:sk-|ghp_|AKIA)[A-Za-z0-9_-]+|eyJ[\w-]+(?:\.[\w-]+){0,2})")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
# Comments and complete strings of a JSON/TOML array, its brackets, or a quote that never closes.
_ARRAY_TOKEN_RE = re.compile(
    r"#[^\r\n]*"
    r"|\"\"\"(?:\\.|(?!\"\"\")[^\\])*+\"\"\"|(?!\"\"\")\"(?:\\.|[^\"\\])*+\""
    r"|'''.*?'''|(?!''')'[^']*'"
    r"|[\[\]\"']",
    re.DOTALL,
)


def is_sensitive_key(key: str) -> bool:
    # Preserve acronym boundaries in e.g. OAuthToken, APIKey and userJWT.
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", key)
    return bool(_SENSITIVE_WORDS_RE.search(_NON_ALNUM_RE.sub("_", words.lower()).strip("_")))


def _redact_pem_blocks(text: str) -> str:
    begin, end, private = "-----BEGIN ", "-----END ", "PRIVATE KEY-----"
    if private not in text:
        return text
    out: list[str] = []
    pos = 0
    while (start := text.find(begin, pos)) >= 0:
        header = text.find(private, start + len(begin), start + 80)
        if header < 0:
            out.append(text[pos : start + len(begin)])
            pos = start + len(begin)
            continue
        out.extend((text[pos:start], REDACTED_PLACEHOLDER))
        footer = text.find(end, header + len(private))
        closed = text.find(private, footer + len(end), footer + 80) if footer >= 0 else -1
        if closed < 0:
            # Unclosed private key block: redact through end of text to fail closed.
            return "".join(out)
        pos = closed + len(private)
    return "".join(out) + text[pos:]


def _scan_bracketed_array_end(text: str, start: int) -> int | None:
    """Return index just past the matching ']' for a JSON/TOML array, or None if unclosed."""
    depth = 0
    for match in _ARRAY_TOKEN_RE.finditer(text, start):
        piece = match.group()
        if piece in {'"', "'"}:
            return None
        depth += (piece == "[") - (piece == "]")
        if depth == 0:
            return match.end()
    return None


def _redact_quoted_value(val: str) -> str:
    quote = next((q for q in ('"""', "'''", '"', "'") if val.startswith(q)), "")
    return f"{quote}{REDACTED_PLACEHOLDER}{quote}"


def _redact_header_value(header: str, val: str) -> str:
    scheme = _AUTH_SCHEME_RE.match(val) if header.lower() == "authorization" else None
    return f"{scheme.group(1)} {REDACTED_PLACEHOLDER}" if scheme else REDACTED_PLACEHOLDER


def _redact_quoted_header(match: re.Match[str]) -> str:
    quote = match.group()[0]
    header, sep, val = match.group(*(("dh", "ds", "dv") if quote == '"' else ("sh", "ss", "sv")))
    stripped = val.lstrip(" \t")
    leading_ws = val[: len(val) - len(stripped)]
    return f"{quote}{header}{sep}{leading_ws}{_redact_header_value(header, stripped)}{quote}"


def _redact_header_line(match: re.Match[str]) -> str:
    indent, header, sep, val, eol = match.groups()
    return f"{indent}{header}{sep}{_redact_header_value(header, val)}{eol}"


def _redact_quoted_eq_flag(match: re.Match[str]) -> str:
    quote = match.group()[0]
    flag_eq: str = match.group("df" if quote == '"' else "sf")
    if not is_sensitive_key(flag_eq):
        return match.group()
    return f"{quote}{flag_eq}{REDACTED_PLACEHOLDER}{quote}"


def _redact_query_param(match: re.Match[str]) -> str:
    prefix, key = match.group(1, 2)
    return f"{prefix}{key}={REDACTED_PLACEHOLDER}" if is_sensitive_key(key) else match.group()


def _redact_flag_values(pattern: re.Pattern[str], text: str) -> str:
    out: list[str] = []
    pos = 0
    while match := pattern.search(text, pos):
        if is_sensitive_key(match.group("flag")):
            out.extend((text[pos : match.start("val")], _redact_quoted_value(match.group("val"))))
            pos = match.end()
        else:
            # The value of a benign flag can itself be a flag.
            out.append(text[pos : match.end("flag")])
            pos = match.end("flag")
    return "".join(out) + text[pos:]


def redact_sensitive_text(text: str) -> str:
    """Redact credentials, tokens, URL userinfo, and private keys from free-form text."""
    if not isinstance(text, str):
        raise FabricError(f"Expected string for redaction, got {type(text).__name__}")
    if not text:
        return text

    result = _redact_pem_blocks(text)
    if "://" in result and "@" in result:
        result = _URL_USERINFO_RE.sub(rf"\1{REDACTED_PLACEHOLDER}@", result)

    has_quote = '"' in result or "'" in result
    if "=" in result and ("?" in result or "&" in result):
        result = _URL_QUERY_PARAM_RE.sub(_redact_query_param, result)
    if ":" in result and has_quote:
        result = _QUOTED_HEADER_RE.sub(_redact_quoted_header, result)
    if "--" in result:
        if has_quote and "=" in result:
            result = _CLI_QUOTED_EQ_FLAG_RE.sub(_redact_quoted_eq_flag, result)
        if has_quote and "," in result:
            result = _redact_flag_values(_CLI_QUOTED_PAIR_RE, result)
        result = _redact_flag_values(_CLI_SPACE_FLAG_RE, result)

    lowered = result.lower()
    if any(scheme in lowered for scheme in _AUTH_SCHEMES):
        result = _FREEFORM_AUTH_SCHEME_RE.sub(
            lambda m: f"{m.group(1) or m.group(3)}{m.group(2) or m.group(4)}{REDACTED_PLACEHOLDER}",
            result,
        )

    if ":" in result:
        result = _HEADER_LINE_RE.sub(_redact_header_line, result)
    result = _TOKEN_RE.sub(REDACTED_PLACEHOLDER, result)
    if "=" not in result and ":" not in result:
        return result

    # A benign key can be followed by another key. Never match the remaining
    # suffix as its value (quadratic on a=a=... or a:a:...).
    out: list[str] = []
    pos = copied = 0
    while match := _KEY_RE.search(result, pos):
        pos = match.end("sep")
        key = match.group("key")
        if not is_sensitive_key(key):
            continue
        end: int | None = None
        shown = REDACTED_PLACEHOLDER
        if result.startswith("[", pos) and not result.startswith(REDACTED_PLACEHOLDER, pos):
            end, shown = _scan_bracketed_array_end(result, pos), f'["{REDACTED_PLACEHOLDER}"]'
        elif value := _VALUE_RE.match(result, pos):
            if key.lower() == "authorization" and value.group().lower() in _AUTH_SCHEMES:
                continue
            end, shown = value.end(), _redact_quoted_value(value.group())
        elif not result.startswith(('"', "'"), pos):
            continue
        if end is None:
            # Truncated array or quoted credential in a bounded log.
            return "".join(out) + result[copied:pos] + REDACTED_PLACEHOLDER
        out.extend((result[copied:pos], shown))
        copied = pos = end
    out.append(result[copied:])
    return "".join(out)

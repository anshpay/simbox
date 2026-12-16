"""Credential scrubbing shared by driver diagnostics, state and trace serialization."""

from __future__ import annotations

import re

from simbox.errors import FabricError

REDACTED_PLACEHOLDER = "[REDACTED]"

_SENSITIVE_WORD_PARTS: frozenset[str] = frozenset(
    {
        "token",
        "tokens",
        "secret",
        "secrets",
        "password",
        "passwords",
        "passwd",
        "apikey",
        "authorization",
        "cookie",
        "cookies",
        "credential",
        "credentials",
        "jwt",
    }
)
_SENSITIVE_COMPOUND_PARTS: tuple[str, ...] = (
    "access_key",
    "session_key",
    "api_key",
    "api_keys",
    "auth_token",
    "auth_tokens",
    "private_key",
    "private_keys",
)

_URL_USERINFO_RE = re.compile(r"([A-Za-z][A-Za-z0-9+.-]{0,15}://)([^/\s@\"'<>]+)@")
_URL_QUERY_PARAM_RE = re.compile(r"([?&])([A-Za-z0-9_.-]{1,64})=([^&#\s\"'<>]*)")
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
    r"(?<![A-Za-z0-9_-])(--[A-Za-z0-9][A-Za-z0-9_-]{0,63})([ \t]+)"
    r"(?:\"((?:\\.|[^\"\\\r\n])*)\"|'([^'\r\n]*)'|(\[REDACTED\]|[^\s\"'`,;})\]]+))"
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


def is_sensitive_key(key: str) -> bool:
    # Preserve acronym boundaries in e.g. OAuthToken, APIKey and userJWT.
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", key)
    normalized = _NON_ALNUM_RE.sub("_", words.strip().lower()).strip("_")
    if not normalized:
        return False
    parts = normalized.split("_")
    if any(part in _SENSITIVE_WORD_PARTS for part in parts):
        return True
    wrapped = f"_{normalized}_"
    return any(f"_{compound}_" in wrapped for compound in _SENSITIVE_COMPOUND_PARTS)


def _redact_pem_blocks(text: str) -> str:
    if "PRIVATE KEY-----" not in text:
        return text
    out: list[str] = []
    pos = 0
    marker_begin = "-----BEGIN "
    marker_priv = "PRIVATE KEY-----"
    marker_end_prefix = "-----END "
    while True:
        start = text.find(marker_begin, pos)
        if start < 0:
            out.append(text[pos:])
            break
        priv_idx = text.find(marker_priv, start + len(marker_begin), start + 80)
        if priv_idx < 0:
            out.append(text[pos : start + len(marker_begin)])
            pos = start + len(marker_begin)
            continue
        out.append(text[pos:start])
        out.append(REDACTED_PLACEHOLDER)
        after_header = priv_idx + len(marker_priv)
        end_start = text.find(marker_end_prefix, after_header)
        if end_start < 0:
            # Unclosed private key block: redact through end of text to fail closed.
            pos = len(text)
            break
        end_priv = text.find(marker_priv, end_start + len(marker_end_prefix), end_start + 80)
        if end_priv < 0:
            pos = len(text)
            break
        pos = end_priv + len(marker_priv)
    return "".join(out)


def _scan_bracketed_array_end(text: str, start: int) -> int | None:
    """Return index just past the matching ']' for a JSON/TOML array, or None if unclosed."""
    depth = 0
    idx = start
    length = len(text)
    while idx < length:
        ch = text[idx]
        if ch == "#":
            while idx < length and text[idx] not in "\r\n":
                idx += 1
            continue
        if text.startswith('"""', idx):
            idx += 3
            while idx < length:
                if text[idx] == "\\":
                    idx += 2
                    continue
                if text.startswith('"""', idx):
                    idx += 3
                    break
                idx += 1
            else:
                return None
            continue
        if text.startswith("'''", idx):
            end_idx = text.find("'''", idx + 3)
            if end_idx < 0:
                return None
            idx = end_idx + 3
            continue
        if ch == '"':
            idx += 1
            while idx < length:
                if text[idx] == "\\":
                    idx += 2
                    continue
                if text[idx] == '"':
                    idx += 1
                    break
                idx += 1
            else:
                return None
            continue
        if ch == "'":
            end_idx = text.find("'", idx + 1)
            if end_idx < 0:
                return None
            idx = end_idx + 1
            continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return idx + 1
        idx += 1
    return None


def _redact_quoted_value(val: str) -> str:
    if val == REDACTED_PLACEHOLDER:
        return REDACTED_PLACEHOLDER
    if val.startswith("[") and val.endswith("]"):
        return f'["{REDACTED_PLACEHOLDER}"]'
    if val.startswith('"""') and val.endswith('"""') and len(val) >= 6:
        return f'"""{REDACTED_PLACEHOLDER}"""'
    if val.startswith("'''") and val.endswith("'''") and len(val) >= 6:
        return f"'''{REDACTED_PLACEHOLDER}'''"
    if val.startswith('"') and val.endswith('"') and len(val) >= 2:
        return f'"{REDACTED_PLACEHOLDER}"'
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return f"'{REDACTED_PLACEHOLDER}'"
    return REDACTED_PLACEHOLDER


def _redact_quoted_headers(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        if match.group("dh") is not None:
            quote = '"'
            header = match.group("dh")
            sep = match.group("ds")
            val = match.group("dv")
        else:
            quote = "'"
            header = match.group("sh")
            sep = match.group("ss")
            val = match.group("sv")
        stripped = val.lstrip(" \t")
        leading_ws = val[: len(val) - len(stripped)]
        scheme_match = _AUTH_SCHEME_RE.match(stripped)
        if header.lower() == "authorization" and scheme_match is not None:
            return (
                f"{quote}{header}{sep}{leading_ws}"
                f"{scheme_match.group(1)} {REDACTED_PLACEHOLDER}{quote}"
            )
        return f"{quote}{header}{sep}{leading_ws}{REDACTED_PLACEHOLDER}{quote}"

    return _QUOTED_HEADER_RE.sub(_replace, text)


def _redact_cli_quoted_eq_flags(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        if match.group("df") is not None:
            quote, flag_eq = '"', match.group("df")
        else:
            quote, flag_eq = "'", match.group("sf")
        if not is_sensitive_key(flag_eq[:-1]):
            return match.group(0)
        return f"{quote}{flag_eq}{REDACTED_PLACEHOLDER}{quote}"

    return _CLI_QUOTED_EQ_FLAG_RE.sub(_replace, text)


def _redact_cli_quoted_pairs(text: str) -> str:
    out: list[str] = []
    pos = 0
    while True:
        match = _CLI_QUOTED_PAIR_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        flag = match.group("flag")
        if not is_sensitive_key(flag):
            next_pos = match.end("flag") + 1
            out.append(text[pos:next_pos])
            pos = next_pos
            continue
        out.append(text[pos : match.start("val")])
        out.append(_redact_quoted_value(match.group("val")))
        pos = match.end()
    return "".join(out)


def _redact_cli_space_flags(text: str) -> str:
    out: list[str] = []
    pos = 0
    while True:
        match = _CLI_SPACE_FLAG_RE.search(text, pos)
        if match is None:
            out.append(text[pos:])
            break
        flag, ws = match.group(1), match.group(2)
        if not is_sensitive_key(flag):
            next_pos = match.end(1)
            out.append(text[pos:next_pos])
            pos = next_pos
            continue
        out.append(text[pos : match.start()])
        if match.group(3) is not None:
            out.append(f'{flag}{ws}"{REDACTED_PLACEHOLDER}"')
        elif match.group(4) is not None:
            out.append(f"{flag}{ws}'{REDACTED_PLACEHOLDER}'")
        else:
            out.append(f"{flag}{ws}{REDACTED_PLACEHOLDER}")
        pos = match.end()
    return "".join(out)


def redact_sensitive_text(text: str) -> str:
    """Redact credentials, tokens, URL userinfo, and private keys from free-form text."""
    if not isinstance(text, str):
        raise FabricError(f"Expected string for redaction, got {type(text).__name__}")
    if not text:
        return text

    result = _redact_pem_blocks(text)
    if "://" in result and "@" in result:
        result = _URL_USERINFO_RE.sub(rf"\1{REDACTED_PLACEHOLDER}@", result)

    if "=" in result and ("?" in result or "&" in result):

        def _replace_query(match: re.Match[str]) -> str:
            prefix, key = match.group(1), match.group(2)
            if is_sensitive_key(key):
                return f"{prefix}{key}={REDACTED_PLACEHOLDER}"
            return match.group(0)

        result = _URL_QUERY_PARAM_RE.sub(_replace_query, result)

    if ":" in result and ('"' in result or "'" in result):
        result = _redact_quoted_headers(result)

    if "--" in result:
        has_quote = '"' in result or "'" in result
        if has_quote and "=" in result:
            result = _redact_cli_quoted_eq_flags(result)
        if has_quote and "," in result:
            result = _redact_cli_quoted_pairs(result)
        result = _redact_cli_space_flags(result)

    lowered = result.lower()
    if "bearer" in lowered or "mesh" in lowered or "worker" in lowered or "basic" in lowered:
        result = _FREEFORM_AUTH_SCHEME_RE.sub(
            lambda m: f"{m.group(1) or m.group(3)}{m.group(2) or m.group(4)}{REDACTED_PLACEHOLDER}",
            result,
        )

    if ":" in result:

        def _replace_header_line(match: re.Match[str]) -> str:
            indent, header, sep, val, eol = (
                match.group(1),
                match.group(2),
                match.group(3),
                match.group(4),
                match.group(5),
            )
            scheme_match = _AUTH_SCHEME_RE.match(val)
            if header.lower() == "authorization" and scheme_match is not None:
                return f"{indent}{header}{sep}{scheme_match.group(1)} {REDACTED_PLACEHOLDER}{eol}"
            return f"{indent}{header}{sep}{REDACTED_PLACEHOLDER}{eol}"

        result = _HEADER_LINE_RE.sub(_replace_header_line, result)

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
        if result.startswith("[", pos) and not result.startswith(REDACTED_PLACEHOLDER, pos):
            arr_end = _scan_bracketed_array_end(result, pos)
            if arr_end is None:
                return "".join(out) + result[copied:pos] + REDACTED_PLACEHOLDER
            out.extend((result[copied:pos], f'["{REDACTED_PLACEHOLDER}"]'))
            copied = pos = arr_end
            continue
        value = _VALUE_RE.match(result, pos)
        if value is None:
            if result.startswith(('"', "'"), pos):
                # Truncated quoted credential in a bounded log.
                return "".join(out) + result[copied:pos] + REDACTED_PLACEHOLDER
            continue
        val = value.group()
        if key.lower() == "authorization" and val.lower() in {"bearer", "mesh", "worker", "basic"}:
            continue
        out.extend((result[copied:pos], _redact_quoted_value(val)))
        copied = pos = value.end()
    out.append(result[copied:])
    return "".join(out)

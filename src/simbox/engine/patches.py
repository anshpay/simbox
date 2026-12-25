"""Upstream reims-vgpu build script and Rust source patchers for Linux hosts."""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from textwrap import indent

from simbox.engine.models import DEFAULT_TCG_TB_SIZE_MB, QemuRsPatchResult
from simbox.errors import EngineInstallError

_MARCH_FLAG_RE = re.compile(r"(?:^|[ \t\r\n])-march=([^ \t\r\n]+)")
_COMPILER_FLAG_OPTIONS = ("--extra-cflags", "--extra-cxxflags", "--extra-objcflags")
_COMPILER_FLAG_PREFIXES = (
    *(f"{option}=" for option in _COMPILER_FLAG_OPTIONS),
    "CFLAGS=",
    "CXXFLAGS=",
    "OBJCFLAGS=",
)
_RUSTFLAGS_TARGET_CPU_RE = re.compile(r"(?:^|\s)(?:-C\s*|--codegen(?:\s+|=))target[-_]cpu=")
_TARGET_CPU_RE = re.compile(r"(?:-C|--codegen=)target[-_]cpu=(.*)", re.DOTALL)
_PKG_CONFIG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
_PKG_CONFIG_VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)*\Z")
MIN_LIBURING_VERSION = "0.3"
_BASH_UNQUOTED_SEPARATORS = (" ", "\t", "\n")
_MEMTOTAL_RE = re.compile(r"^MemTotal:\s+([0-9]+)\s*kB\s*$")
_PROC_MEMINFO = Path("/proc/meminfo")
_MAX_MEMINFO_BYTES = 256 * 1024
_MAX_MEMINFO_KB_DIGITS = 20
_INSTALL_CTL_HOST_KEYS = {
    ("Linux", "x86_64"): "Linux/x86_64",
    ("Linux", "amd64"): "Linux/x86_64",
    ("Linux", "aarch64"): "Linux/aarch64",
    ("Linux", "arm64"): "Linux/aarch64",
    ("Darwin", "arm64"): "Darwin/arm64",
    ("Darwin", "aarch64"): "Darwin/arm64",
}


_HOST_RS_VMAPPLE_TCG_LINE = '(Profile::VmappleArm64, "tcg") => "tcg,thread=multi",'
_IO_URING_PROBE = """\
#[cfg(target_os = "linux")]
fn simbox_io_uring_usable(
    extra_env: &std::collections::BTreeMap<String, String>,
) -> bool {
    let disabled = extra_env
        .get("REIMS_DISABLE_IO_URING")
        .map(String::as_str)
        .map_or_else(
            || std::env::var("REIMS_DISABLE_IO_URING").as_deref() == Ok("1"),
            |v| v == "1",
        );
    if disabled {
        return false;
    }
    let mut params = [0u64; 15];
    let fd = unsafe {
        libc::syscall(
            libc::SYS_io_uring_setup,
            1u32 as libc::c_uint,
            params.as_mut_ptr().cast::<libc::c_void>(),
        )
    };
    if fd >= 0 {
        unsafe { libc::close(fd as libc::c_int) };
        true
    } else {
        false
    }
}
#[cfg(not(target_os = "linux"))]
fn simbox_io_uring_usable(
    _extra_env: &std::collections::BTreeMap<String, String>,
) -> bool {
    false
}
"""
_QEMU_RS_VIRTIO_BLOCK = """\
        DiskController::Virtio => push(&[
            "-object",
            "iothread,id=io0",
            "-drive",
            &format!("{disk},discard=unmap"),
            "-device",
            "virtio-blk-pci,drive=disk,iothread=io0,addr=0x6",
        ]),"""
_QEMU_RS_VIRTIO_PATCHED_NO_URING = _QEMU_RS_VIRTIO_BLOCK.replace(
    "iothread=io0,addr", "iothread=io0,num-queues=4,addr"
)
_QEMU_RS_VIRTIO_PATCHED_URING = (
    "        DiskController::Virtio => {\n"
    + indent(_IO_URING_PROBE, " " * 12)
    + """\
            let use_uring =
                ctx.host.os == Os::Linux && simbox_io_uring_usable(&c.extra_env);
            let aio_opt = if use_uring { ",aio=io_uring" } else { "" };
            push(&[
                "-object",
                "iothread,id=io0",
                "-drive",
                &format!("{disk},discard=unmap{aio_opt}"),
                "-device",
                "virtio-blk-pci,drive=disk,iothread=io0,num-queues=4,addr=0x6",
            ]);
        }"""
)
_QEMU_RS_VMAPPLE_BLOCK = """\
    push(&[
        "-drive",
        &format!("file={aux},if=pflash,format=raw"),
        "-drive",
        &format!("file={disk},if=pflash,format={format}"),
        "-drive",
        &format!("file={aux},if=none,id=aux,format=raw"),
        "-drive",
        &format!("file={disk},if=none,id=root,format={format}"),
        "-device",
        "vmapple-virtio-blk-pci,variant=aux,drive=aux",
        "-device",
        "vmapple-virtio-blk-pci,variant=root,drive=root",
    ]);"""
_QEMU_RS_VMAPPLE_PATCHED_NO_URING = (
    _QEMU_RS_VMAPPLE_BLOCK.replace(
        "    push(&[\n", '    push(&[\n        "-object",\n        "iothread,id=io0",\n'
    )
    .replace("id=root,format={format}", "id=root,format={format},discard=unmap")
    .replace("drive=root", "drive=root,iothread=io0")
)
_QEMU_RS_VMAPPLE_PATCHED_URING = (
    "    let vmapple_aio_opt = {\n"
    + indent(_IO_URING_PROBE, " " * 8)
    + """\
        if ctx.host.os == Os::Linux && simbox_io_uring_usable(&c.extra_env) {
            ",aio=io_uring"
        } else {
            ""
        }
    };
"""
    + _QEMU_RS_VMAPPLE_PATCHED_NO_URING.replace(
        '&format!("file={disk},if=none,id=root,format={format},discard=unmap"),',
        """\
&format!(
            "file={disk},if=none,id=root,format={format}{vmapple_aio_opt},discard=unmap"
        ),""",
    )
)
_QEMU_RS_LEGACY_HDA_BLOCK = """\
    if c.audio.enabled {
        let sound = virtio_sound(vm, ctx, Some(("0x7", "0x8")));
        push(&sound.iter().map(String::as_str).collect::<Vec<_>>());
        // At ICH9's own slot for it.
        push(&["-device", "ich9-intel-hda,id=hda,addr=0x1b"]);
        push(&["-device", "hda-output,bus=hda.0,audiodev=snd0"]);
    }"""
_QEMU_RS_LEGACY_HDA_PATCHED = """\
    if c.audio.enabled {
        let sound = virtio_sound(vm, ctx, Some(("0x7", "0x8")));
        push(&sound.iter().map(String::as_str).collect::<Vec<_>>());
        if c.extra_env.get("REIMS_NO_LEGACY_HDA").map(String::as_str) != Some("1") {
            // At ICH9's own slot for it.
            push(&["-device", "ich9-intel-hda,id=hda,addr=0x1b"]);
            push(&["-device", "hda-output,bus=hda.0,audiodev=snd0"]);
        }
    }"""


def _odd_trailing_backslashes(text: str) -> bool:
    return (len(text) - len(text.rstrip("\\"))) % 2 == 1


def _ends_with_unescaped_separator(text: str) -> bool:
    """Return True if ``text`` ends with an unescaped bash separator."""
    return text.endswith(_BASH_UNQUOTED_SEPARATORS) and not _odd_trailing_backslashes(text[:-1])


def _append_configure_flags(configure_block: str, flags: Sequence[str]) -> str:
    """Append flags inside a bash `(...)` configure array while preserving formatting."""
    if not flags:
        return configure_block
    inner = configure_block[:-1]
    body, newline, closing_indent = inner.rpartition("\n")
    if newline and not closing_indent.strip(" \t"):
        flag_indent = next(
            (
                line[: len(line) - len(stripped)]
                for line in reversed(body.splitlines())
                if (stripped := line.lstrip(" \t")) and not stripped.startswith(("(", "#"))
            ),
            "      ",
        )
        injected = "".join(f"{flag_indent}{flag}\n" for flag in flags)
        continuation_break = "\n" if not flag_indent and _odd_trailing_backslashes(body) else ""
        return f"{body}\n{continuation_break}{injected}{closing_indent})"
    sep = "" if inner == "(" or _ends_with_unescaped_separator(inner) else " "
    return f"{inner}{sep}{' '.join(flags)})"


_ANSI_C_SIMPLE_ESCAPES = dict(zip("abeEfnrtv\\'\"?", "\a\b\x1b\x1b\f\n\r\t\v\\'\"?", strict=True))
_ANSI_C_NUMBER_RE = re.compile(
    r"([0-7]{1,3})|x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})"
)
_CMD_PREFIX_KEYWORDS = frozenset(
    {"if", "elif", "then", "else", "while", "until", "do", "!", "{", "time", "coproc"}
)


def _decode_ansi_c_escape(text: str, pos: int) -> tuple[str, int]:
    """Decode one Bash ANSI-C ``$'...'`` escape starting at ``text[pos] == '\\\\'``."""
    nxt = text[pos + 1]
    simple = _ANSI_C_SIMPLE_ESCAPES.get(nxt)
    if simple is not None:
        return simple, pos + 2
    number = _ANSI_C_NUMBER_RE.match(text, pos + 1)
    if number is not None:
        octal, byte, *wide = number.groups()
        if octal:
            return chr(int(octal, 8) & 0xFF), number.end()
        code = int(byte or wide[0] or wide[1], 16)
        if code <= 0x10FFFF and not 0xD800 <= code <= 0xDFFF:
            return chr(code), number.end()
        return text[pos : number.end()], number.end()
    if nxt == "c" and pos + 2 < len(text):
        end = pos + 4 if text[pos + 2] == "\\" and pos + 3 < len(text) else pos + 3
        ctrl = text[end - 1]
        if ord(ctrl) < 128:
            return "\x7f" if ctrl == "?" else chr(ord(ctrl.upper()) & 0x1F), end
        return text[pos:end], end
    return text[pos : pos + 2], pos + 2


@dataclass(slots=True)
class _Frame:
    """One open ``$(...)`` (``cmd``), ``((...))`` (``arith``) or ``${...}`` (``param``)."""

    quote: str
    kind: str
    cmd_pos: bool = False
    after_time: bool = False
    # State of each open ``case``: word, in, pattern, pattern_paren or body.
    cases: list[str] = field(default_factory=list)

    @property
    def in_body(self) -> bool:
        return not self.cases or self.cases[-1] == "body"

    def expect_command(self) -> None:
        if self.in_body:
            self.cmd_pos, self.after_time = True, False

    def finish_word(self, word: str | None) -> None:
        """Update ``case`` and command position after one word (None: not a literal word)."""
        if self.kind != "cmd":
            return
        state = self.cases[-1] if self.cases else "body"
        if state.startswith("pattern") and (state == "pattern_paren" or word != "esac"):
            return
        was_command, after_time = self.cmd_pos, self.after_time
        self.cmd_pos = self.after_time = False
        if state == "pattern":
            self.cases.pop()
        elif state == "word":
            self.cases[-1] = "in"
        elif state == "in":
            if word == "in":
                self.cases[-1] = "pattern"
        elif was_command:
            if word == "esac" and self.cases:
                self.cases.pop()
            elif word == "case":
                self.cases.append("word")
            elif word == "time":
                self.cmd_pos = self.after_time = True
            elif after_time and word in ("-p", "--"):
                self.cmd_pos, self.after_time = True, word == "-p"
            else:
                self.cmd_pos = word in _CMD_PREFIX_KEYWORDS


def _scan_backtick_end(text: str, start: int) -> int:
    """Return index of the matching unescaped backtick, or at least ``len(text)`` if none."""
    end = start + 1
    while end < len(text) and text[end] != "`":
        end += 2 if text[end] == "\\" else 1
    return end


def _scan_configure_array(text: str, opening: int) -> tuple[int, list[tuple[int, int, str]]]:
    """Return the exclusive array end and source spans of its top-level shell words.

    Substitutions are opaque to flag detection. Each open one is a ``_Frame`` that saves the
    enclosing quote, so command, arithmetic and parameter expansions follow Bash syntax rules.
    """
    spans: list[tuple[int, int, str]] = []
    nested: list[_Frame] = []
    quote = ""
    start: int | None = None
    word: list[str] = []
    boundary = True
    # Unquoted token inside a nested substitution: "" when none, None when not a literal word.
    token: str | None = ""

    def finish_token() -> None:
        nonlocal token
        if token != "":
            nested[-1].finish_word(token)
        token = ""

    def add(value: str) -> None:
        nonlocal token
        if nested:
            token = None
        else:
            word.append(value)

    i = opening + 1
    while i < len(text):
        ch = text[i]
        top = nested[-1] if nested else None
        kind = top.kind if top else None
        if not quote:
            if not nested and text.startswith((";;", ";&"), i):
                break
            if kind == "param" and ch == "}":
                quote = nested.pop().quote
                token = None
                boundary = False
                i += 1
                continue
            if top and kind == "cmd" and text.startswith((";;", ";&"), i):
                finish_token()
                top.cmd_pos, top.after_time = top.cases[-1:] != ["body"], False
                if not top.cmd_pos:
                    top.cases[-1] = "pattern"
                boundary = True
                i += 3 if text.startswith(";;&", i) else 2
                continue
            if kind != "param" and (ch in _BASH_UNQUOTED_SEPARATORS or ch == ")"):
                if nested:
                    finish_token()
                elif start is not None:
                    spans.append((start, i, "".join(word)))
                    word.clear()
                    start = None
                i += 1
                boundary = True
                if ch == ")":
                    if top is None:
                        return i, spans
                    if top.cases[-1:] in (["pattern"], ["pattern_paren"]):
                        top.cases[-1] = "body"
                        top.expect_command()
                    else:
                        quote = nested.pop().quote
                        token = None
                        boundary = False
                elif top and ch == "\n" and kind == "cmd":
                    top.expect_command()
                continue
            if boundary and ch == "#" and kind in (None, "cmd"):
                i = text.find("\n", i)
                if i < 0:
                    break
                continue

        # A removed continuation cannot start a word or change whether # is literal.
        if quote in ("", '"') and text.startswith("\\\n", i):
            i += 2
            continue
        if not nested and start is None:
            start = i
        boundary = False
        if ch == "\\" and i + 1 < len(text):
            if quote == "$'":
                decoded, i = _decode_ansi_c_escape(text, i)
                add(decoded)
                continue
            if not quote or (quote == '"' and text[i + 1] in '"\\$`'):
                add(text[i + 1])
                i += 2
                continue
        opened: list[_Frame] | None = None
        if quote and ch == quote[-1]:
            quote = ""
        elif not quote and (ch in "'\"" or text.startswith("$'", i)):
            quote = ch if ch != "$" else "$'"
            if nested:
                token = None
            i += len(quote) - 1
        elif quote not in ("", '"'):
            add(ch)
        elif ch == "`":
            # Legacy substitutions end at the first unescaped backtick.
            i = _scan_backtick_end(text, i)
            if i >= len(text):
                quote = "`"
                break
            add("`...`")
        elif text.startswith("$((", i):
            opened = [_Frame(quote, "arith"), _Frame("", "arith")]
            i += 2
        elif text.startswith("${", i):
            opened = [_Frame(quote, "param")]
            i += 1
        elif text.startswith("$(", i):
            opened = [_Frame(quote, "cmd", True)]
            i += 1
        elif not quote and ch == "(" and kind != "param":
            opened = [_Frame("", "cmd", True)]
            if top and kind == "arith":
                opened = [_Frame("", "arith")]
            elif top:
                finish_token()
                if top.cases[-1:] == ["pattern"]:
                    top.cases[-1] = "pattern_paren"
                    top.cmd_pos = top.after_time = False
                    opened = []
                elif top.cmd_pos and top.in_body and text.startswith("((", i):
                    opened = [_Frame("", "arith"), _Frame("", "arith")]
                    i += 1
        elif top is None:
            word.append(ch)
        elif not quote and kind == "cmd" and ch in ";&|<>":
            finish_token()
            if ch in ";&|":
                top.expect_command()
            boundary = True
        else:
            token = None if quote or kind != "cmd" or token is None else token + ch
        if opened is not None:
            if top is None:
                # Keep the word nonliteral without exposing command arguments as flags.
                word.append("${...}" if opened[0].kind == "param" else "$(...)")
            nested.extend(opened)
            token = ""
            quote = ""
            boundary = nested[-1].kind != "param"
        i += 1

    closing = "}" if nested and nested[-1].kind == "param" else ")"
    raise EngineInstallError(
        f"Unterminated QEMU_CONFIGURE array in scripts/install-ctl.sh "
        f"at line {text.count(chr(10), 0, opening) + 1}",
        hint=(
            "Check quotes, substitutions and the closing parenthesis. "
            f"Expected {quote[-1:] or closing!r}."
        ),
    )


def _scan_configure_block_spans(configure_block: str) -> list[tuple[int, int, str]]:
    """Scan a complete Bash configure array, returning (start, end, value) per word."""
    if not configure_block.startswith("("):
        raise EngineInstallError("Expected QEMU_CONFIGURE array opening '('")
    end, spans = _scan_configure_array(configure_block, 0)
    if end != len(configure_block):
        raise EngineInstallError("Unexpected text after QEMU_CONFIGURE array")
    return spans


def _replace_configure_block(
    script_text: str, match: re.Match[str], new_block: str
) -> tuple[str, bool]:
    patched = script_text[: match.start(2)] + new_block + script_text[match.end() :]
    return patched, patched != script_text


def patch_install_ctl_disable_spice(
    script_text: str,
    *,
    host_key: str | None = "Linux/x86_64",
) -> tuple[str, bool]:
    """Patch host_key's QEMU_CONFIGURE in scripts/install-ctl.sh to disable SPICE server."""
    match = find_qemu_configure_block(script_text, host_key=host_key)
    if match is None:
        target_label = host_key or f"{platform.system()}/{platform.machine()}"
        raise EngineInstallError(
            f"Could not locate {target_label} QEMU_CONFIGURE=(...) block in scripts/install-ctl.sh",
            hint="Upstream reims-vgpu scripts/install-ctl.sh format may have changed.",
        )

    new_block = match.group(2)
    spans = _scan_configure_block_spans(new_block)
    tokens = [value for _, _, value in spans]
    if configure_tri_state_flag(tokens, "--disable-spice", "--enable-spice") is True:
        return script_text, False

    enabled = [(start, end) for start, end, value in spans if value == "--enable-spice"]
    if not enabled:
        new_block = _append_configure_flags(new_block, ["--disable-spice"])
    for start, end in reversed(enabled):
        flag = "--disable-spice"
        if start == enabled[0][0] and "--enable-spice-protocol" not in tokens:
            flag += " --enable-spice-protocol"
        new_block = new_block[:start] + flag + new_block[end:]
    return _replace_configure_block(script_text, match, new_block)


def detect_host_ram_bytes() -> int | None:
    """Return total host RAM in bytes from /proc/meminfo, or None if unavailable."""
    try:
        with _PROC_MEMINFO.open("rb") as fh:
            raw = fh.read(_MAX_MEMINFO_BYTES).decode("utf-8", errors="replace")
    except OSError:
        return None
    for line in raw.splitlines():
        match = _MEMTOTAL_RE.match(line.strip())
        if match:
            kb_token = match.group(1)
            return int(kb_token) * 1024 or None if len(kb_token) <= _MAX_MEMINFO_KB_DIGITS else None
    return None


def _has_unsafe_pkg_config_chars(value: str) -> bool:
    """Return True if value contains control chars or any whitespace.

    QEMU's configure writes ``${PKG_CONFIG}`` unquoted into Meson's executable array,
    so any path containing whitespace or control characters cannot be safely shared
    between the host probe and QEMU/Meson configure.
    """
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value)


def _is_executable_file(path: Path) -> bool:
    try:
        return os.path.isfile(path) and os.access(path, os.X_OK)
    except (OSError, ValueError):
        return False


def _absolute_anchor(base_dir: Path | None) -> Path | None:
    try:
        return (base_dir if base_dir is not None else Path.cwd()).absolute()
    except OSError:
        return None


def _absolute_search_path(
    raw: str, base_dir: Path | None, *, keep_empty: bool = False
) -> str | None:
    """Anchor relative entries of a ``PATH``-style list; an empty entry means the anchor."""
    entries: list[str] = []
    for entry in raw.split(os.pathsep):
        if not os.path.isabs(entry) and (entry or not keep_empty):
            anchor = _absolute_anchor(base_dir)
            if anchor is None:
                return None
            entry = str(anchor / entry)
        entries.append(entry)
    return os.pathsep.join(entries)


def _resolve_effective_pkg_config(
    env: Mapping[str, str],
    *,
    base_dir: Path | None = None,
    require_executable_relative: bool = False,
) -> tuple[str | None, bool]:
    """Resolve the effective space-free absolute ``pkg-config`` executable for ``env``.

    Returns ``(resolved_abs_path, should_export_to_env)``. Returns ``(None, False)``
    when ``PKG_CONFIG`` (or its resolved path) is missing, non-executable, or contains
    whitespace/control characters that QEMU/Meson would split.
    """
    cmd = env.get("PKG_CONFIG") or "pkg-config"
    if _has_unsafe_pkg_config_chars(cmd):
        return None, False
    if "/" in cmd:
        if os.path.isabs(cmd):
            return cmd, False
        resolved: str | None = cmd
    else:
        search_path: str | None = os.defpath
        if "PATH" in env:
            search_path = env["PATH"] and _absolute_search_path(env["PATH"], base_dir)
        resolved = shutil.which(cmd, path=search_path) if search_path else None
        require_executable_relative = False
    if not resolved:
        return None, False
    if not os.path.isabs(resolved):
        anchor = _absolute_anchor(base_dir)
        if anchor is None:
            return None, False
        resolved = str(anchor / resolved)
    if _has_unsafe_pkg_config_chars(resolved) or (
        require_executable_relative and not _is_executable_file(Path(resolved))
    ):
        return None, False
    return resolved, True


def normalize_pkg_config_env(
    env: dict[str, str],
    *,
    base_dir: Path | None = None,
) -> None:
    """Resolve space-free PKG_CONFIG and absolutize PKG_CONFIG_PATH/PKG_CONFIG_LIBDIR."""
    resolved_pkg_config, should_export = _resolve_effective_pkg_config(
        env,
        base_dir=base_dir,
        require_executable_relative=True,
    )
    if resolved_pkg_config is not None and should_export:
        env["PKG_CONFIG"] = resolved_pkg_config

    for var_name in ("PKG_CONFIG_PATH", "PKG_CONFIG_LIBDIR"):
        if raw := env.get(var_name):
            normalized = _absolute_search_path(raw, base_dir, keep_empty=True)
            if normalized is None:
                return
            env[var_name] = normalized


def pkg_config_exists(
    pkg: str,
    *,
    min_version: str | None = None,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True if ``${PKG_CONFIG:-pkg-config}`` confirms ``pkg`` (>= ``min_version``) exists."""
    if not isinstance(pkg, str) or not _PKG_CONFIG_NAME_RE.match(pkg):
        return False
    probe_flag = "--exists"
    if min_version is not None:
        if not isinstance(min_version, str) or not _PKG_CONFIG_VERSION_RE.match(min_version):
            return False
        probe_flag = f"--atleast-version={min_version}"
    probe_env = {**(os.environ if env is None else env), "LC_ALL": "C"}
    pkg_config, _ = _resolve_effective_pkg_config(probe_env)
    if pkg_config is None:
        return False
    try:
        proc = subprocess.run(
            [pkg_config, probe_flag, "--", pkg],
            capture_output=True,
            text=True,
            env=probe_env,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def tokenize_configure_block(configure_block: str) -> list[str]:
    """Tokenize the interior of a bash `QEMU_CONFIGURE=(...)` array."""
    if not (configure_block.startswith("(") and configure_block.endswith(")")):
        configure_block = f"({configure_block})"
    return [value for _, _, value in _scan_configure_block_spans(configure_block)]


def configure_tri_state_flag(
    tokens: Sequence[str],
    enable_flag: str,
    disable_flag: str,
) -> bool | None:
    """Return True if enable_flag wins, False if disable_flag wins, or None if neither is set."""
    states = [tok == enable_flag for tok in tokens if tok in (enable_flag, disable_flag)]
    return states[-1] if states else None


def configure_has_march(tokens: Sequence[str], *, native_only: bool = False) -> bool:
    """Return True if configure tokens specify `-march=...` (or last `-march=` is `native`)."""
    marches: list[str] = []
    remaining = iter(tokens)
    for tok in remaining:
        if tok.startswith(_COMPILER_FLAG_PREFIXES):
            marches += _MARCH_FLAG_RE.findall(tok.split("=", 1)[1])
        elif tok in _COMPILER_FLAG_OPTIONS:
            marches += _MARCH_FLAG_RE.findall(next(remaining, ""))
    return marches[-1:] == ["native"] if native_only else bool(marches)


def detect_install_ctl_host_key() -> str | None:
    """Map the current build host (OS, arch) to its scripts/install-ctl.sh case label."""
    return _INSTALL_CTL_HOST_KEYS.get((platform.system(), platform.machine().lower()))


def _scan_host_arm_for_qemu_configure(script_text: str, start: int) -> int | None:
    """Lexically scan a case arm body from ``start`` for ``QEMU_CONFIGURE=(``.

    Ignores ``;;``, ``;&``, and ``esac`` inside comments, quotes, parameter/command
    substitutions, and nested ``case ... esac`` blocks. Returns the index of ``(`` or None.
    """
    i = start
    quote = ""
    line_start = False
    boundary = True
    cmd_pos = True
    case_depth = 0
    # Each open substitution is [its case depth, 1 while a case pattern is expected].
    sub_frames: list[list[int]] = []
    brace_depth = 0
    word = ""

    def arm_ends_with_word() -> bool:
        """Account for a finished word; return True if it is the ``esac`` closing this arm."""
        nonlocal case_depth, cmd_pos, word
        tok, word = word, ""
        if not tok:
            return False
        was_command, cmd_pos = cmd_pos, False
        if brace_depth:
            return False
        if sub_frames:
            frame = sub_frames[-1]
            if was_command and tok == "case":
                frame[:] = frame[0] + 1, 0
            elif was_command and tok == "esac" and frame[0]:
                frame[:] = frame[0] - 1, 0
            elif tok == "in" and frame[0]:
                frame[1] = 1
        elif was_command and tok == "case":
            case_depth += 1
        elif was_command and tok == "esac":
            if not case_depth:
                return True
            case_depth -= 1
        elif was_command:
            cmd_pos = tok in ("then", "do", "else", "elif", "!")
        return False

    while i < len(script_text):
        ch = script_text[i]
        if quote:
            line_start = boundary = False
            if ch == "\\" and quote != "'" and i + 1 < len(script_text):
                i += 1
            elif ch == quote[-1]:
                quote = ""
            i += 1
            continue
        if line_start and ch in " \t":
            i += 1
            continue
        in_arm = not sub_frames and not brace_depth
        if line_start and in_arm and script_text.startswith("QEMU_CONFIGURE=(", i):
            return i + len("QEMU_CONFIGURE=")
        if ch == "\n" or (boundary and ch == "#"):
            i = script_text.find("\n", i)
            if arm_ends_with_word() or i < 0:
                return None
            line_start = boundary = cmd_pos = True
            i += 1
            continue
        if not brace_depth and script_text.startswith((";;", ";&"), i):
            if in_arm and not case_depth:
                return None
            if sub_frames:
                arm_ends_with_word()
                if sub_frames[-1][0]:
                    sub_frames[-1][1] = 1
                line_start = False
                boundary = cmd_pos = True
                i += 3 if script_text.startswith(";;&", i) else 2
                continue
        line_start = False
        if ch in " \t;&|<>":
            if arm_ends_with_word():
                return None
            boundary = True
            cmd_pos = cmd_pos or ch in ";&|"
            i += 1
            continue
        boundary = False
        pair = script_text[i : i + 2]
        if ch == "\\" and len(pair) == 2:
            cmd_pos = False
            word = ""
            i += 2
        elif ch in "'\"`" or pair in ("$'", "${"):
            arm_ends_with_word()
            cmd_pos = False
            if ch == "`":
                i = _scan_backtick_end(script_text, i) + 1
            elif pair == "${":
                brace_depth += 1
                i += 2
            else:
                quote = pair if ch == "$" else ch
                i += len(quote)
        elif ch == "}" and brace_depth:
            brace_depth -= 1
            i += 1
        elif pair == "$(" or (ch == "(" and sub_frames):
            arm_ends_with_word()
            if ch == "$" or not sub_frames[-1][1]:
                sub_frames.append([0, 0])
                cmd_pos = True
            boundary = True
            i += 2 if ch == "$" else 1
        elif ch == ")" and sub_frames:
            arm_ends_with_word()
            cmd_pos = bool(sub_frames[-1][1])
            if cmd_pos:
                sub_frames[-1][1] = 0
            else:
                sub_frames.pop()
            i += 1
        else:
            word += ch
            i += 1
    return None


def find_qemu_configure_block(
    script_text: str,
    host_key: str | None = "Linux/x86_64",
) -> re.Match[str] | None:
    """Locate the QEMU_CONFIGURE=(...) block for host_key in scripts/install-ctl.sh."""
    if not host_key:
        return None
    arm_re = re.compile(rf"^[ \t]*{re.escape(host_key)}\)", re.MULTILINE)
    for arm_match in arm_re.finditer(script_text):
        paren_idx = _scan_host_arm_for_qemu_configure(script_text, arm_match.end())
        if paren_idx is None:
            continue
        end, _ = _scan_configure_array(script_text, paren_idx)
        prefix_text = script_text[arm_match.start() : paren_idx]
        # Preserve the Match API, limiting group 2 to the exact scanned array span.
        return re.compile(
            rf"({re.escape(prefix_text)})(\(.*\))",
            re.DOTALL,
        ).fullmatch(script_text, arm_match.start(), end)
    return None


def _require_bool(name: str, value: object) -> None:
    if not isinstance(value, bool):
        raise EngineInstallError(f"{name} must be a bool, got {value!r}")


def patch_install_ctl_perf_flags(
    script_text: str,
    *,
    disable_qom_cast_debug: bool = True,
    enable_io_uring: bool = False,
    native_march: bool = False,
    host_key: str | None = "Linux/x86_64",
) -> tuple[str, bool]:
    """Inject missing performance configure flags into the host's QEMU_CONFIGURE=(...)."""
    _require_bool("disable_qom_cast_debug", disable_qom_cast_debug)
    _require_bool("enable_io_uring", enable_io_uring)
    _require_bool("native_march", native_march)
    if not (disable_qom_cast_debug or enable_io_uring or native_march):
        return script_text, False

    match = find_qemu_configure_block(script_text, host_key=host_key)
    if match is None:
        return script_text, False

    configure_block = match.group(2)
    tokens = tokenize_configure_block(configure_block)
    missing_flags = [
        flag
        for wanted, flag, opposite in (
            (disable_qom_cast_debug, "--disable-qom-cast-debug", "--enable-qom-cast-debug"),
            (enable_io_uring, "--enable-linux-io-uring", "--disable-linux-io-uring"),
        )
        if wanted and configure_tri_state_flag(tokens, flag, opposite) is not True
    ]
    if native_march and not configure_has_march(tokens):
        # Never inject -O3 or --enable-lto: empirical Zen 3 benchmarks showed L1i bloat
        # slows ARM64 TCG boot by +4.7% and QMP latency by +35%.
        missing_flags.append("'--extra-cflags=-march=native'")
    return _replace_configure_block(
        script_text, match, _append_configure_flags(configure_block, missing_flags)
    )


def vmapple_tcg_line(tb_size_mb: int) -> str:
    """Return the host.rs line that gives VmappleArm64 a TCG TB cache of ``tb_size_mb``."""
    return f'(Profile::VmappleArm64, "tcg") => "tcg,thread=multi,tb-size={tb_size_mb}",'


def patch_reims_ctl_tcg_tb_size(
    host_rs_text: str,
    tb_size_mb: int = DEFAULT_TCG_TB_SIZE_MB,
) -> tuple[str, bool]:
    """Patch crates/reims-ctl/src/host.rs to raise VmappleArm64 TCG TB cache size."""
    is_int = isinstance(tb_size_mb, int) and not isinstance(tb_size_mb, bool)
    if not is_int or not 64 <= tb_size_mb <= 16384:
        display = (
            f"<int ({tb_size_mb.bit_length()} bits)>"
            if is_int and tb_size_mb.bit_length() > 1024
            else repr(tb_size_mb)
        )
        raise EngineInstallError(
            f"tb_size_mb must be an integer between 64 and 16384, got {display}"
        )
    replacement = vmapple_tcg_line(tb_size_mb)
    if replacement in host_rs_text or _HOST_RS_VMAPPLE_TCG_LINE not in host_rs_text:
        return host_rs_text, False
    return host_rs_text.replace(_HOST_RS_VMAPPLE_TCG_LINE, replacement, 1), True


def patch_reims_ctl_qemu_rs(
    qemu_rs_text: str,
    *,
    io_uring_enabled: bool = False,
) -> QemuRsPatchResult:
    """Patch crates/reims-ctl/src/qemu.rs for virtio multiqueue/io_uring, vmapple iothread, HDA.

    Each exact anchor block is replaced once, unless its exact target is already present.
    """
    _require_bool("io_uring_enabled", io_uring_enabled)
    patched = qemu_rs_text
    for label, original, target in (
        (
            "q35 DiskController::Virtio",
            _QEMU_RS_VIRTIO_BLOCK,
            _QEMU_RS_VIRTIO_PATCHED_URING if io_uring_enabled else _QEMU_RS_VIRTIO_PATCHED_NO_URING,
        ),
        (
            "vmapple root block device",
            _QEMU_RS_VMAPPLE_BLOCK,
            _QEMU_RS_VMAPPLE_PATCHED_URING
            if io_uring_enabled
            else _QEMU_RS_VMAPPLE_PATCHED_NO_URING,
        ),
        ("q35 legacy HDA audio", _QEMU_RS_LEGACY_HDA_BLOCK, _QEMU_RS_LEGACY_HDA_PATCHED),
    ):
        hits = patched.count(original)
        if hits == 1:
            patched = patched.replace(original, target, 1)
        elif hits or patched.count(target) != 1:
            raise EngineInstallError(
                f"Could not uniquely locate {label} anchor in crates/reims-ctl/src/qemu.rs "
                f"(found {hits} match(es))",
                hint=(
                    "Upstream reims-vgpu crates/reims-ctl/src/qemu.rs format may have changed; "
                    "re-run with --no-optimize-tcg."
                ),
            )
    return QemuRsPatchResult(
        patched_text=patched,
        changed=patched != qemu_rs_text,
        qemu_storage_tuned=True,
        virtio_io_uring_patched=io_uring_enabled,
        vmapple_iothread_patched=True,
        legacy_hda_gated=True,
    )


def append_native_rustflags(existing: str | None) -> str:
    """Append `-C target-cpu=native` to RUSTFLAGS unless target-cpu is already set."""
    raw = (existing or "").strip()
    if _RUSTFLAGS_TARGET_CPU_RE.search(raw):
        return raw
    return f"{raw} -C target-cpu=native".strip()


def _extract_target_cpu_from_tokens(tokens: Sequence[str]) -> str | None:
    """Return the effective rustc target-cpu value from a flag token sequence, or None."""
    last_cpu: str | None = None
    for idx, tok in enumerate(tokens):
        if tok in ("-C", "--codegen"):
            tok = "".join(["-C", *tokens[idx + 1 : idx + 2]])
        if match := _TARGET_CPU_RE.fullmatch(tok):
            last_cpu = match.group(1)
    return last_cpu


def rust_env_targets_native_cpu(env: Mapping[str, str]) -> bool | None:
    """Return True/False if Cargo env flags deterministically control target-cpu, else None.

    Cargo ignores ``RUSTFLAGS`` and ``.cargo/config.toml`` whenever
    ``CARGO_ENCODED_RUSTFLAGS`` is present (even if empty). A non-empty ``RUSTFLAGS`` also
    overrides config files. When neither overrides config, Cargo may still read
    ``[build].rustflags`` from config, so return ``None`` (unknown).
    """
    if "CARGO_ENCODED_RUSTFLAGS" in env:
        tokens = env["CARGO_ENCODED_RUSTFLAGS"].split("\x1f")
    else:
        tokens = env.get("RUSTFLAGS", "").split()
        if not tokens:
            return None
    return _extract_target_cpu_from_tokens(tokens) == "native"


def append_native_encoded_rustflags(existing: str) -> str:
    """Append `-C\\x1ftarget-cpu=native` to CARGO_ENCODED_RUSTFLAGS unless target-cpu is set."""
    if not existing:
        return "-C\x1ftarget-cpu=native"
    if _extract_target_cpu_from_tokens(existing.split("\x1f")) is not None:
        return existing
    return f"{existing}\x1f-C\x1ftarget-cpu=native"

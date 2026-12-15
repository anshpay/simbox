"""Upstream reims-vgpu build script and Rust source patchers for Linux hosts."""

from __future__ import annotations

import os
import platform
import re
import shutil
import subprocess
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from simbox.engine.models import (
    DEFAULT_TCG_TB_SIZE_MB,
    MIN_TCG_TB_2G_RAM_BYTES,
    QemuRsPatchResult,
    derive_native_cpu,
)
from simbox.errors import EngineInstallError

_CASE_ARM_BODY_RE = r"(?:(?!;;|;&|^[ \t]*esac(?:\s|;|#|$)).)*?"
_MARCH_FLAG_RE = re.compile(r"(?:^|\s)-march=(\S+)")
_RUSTFLAGS_TARGET_CPU_RE = re.compile(r"(?:^|\s)(?:-C\s*|--codegen(?:\s+|=))target[-_]cpu=")
_TARGET_CPU_PREFIXES: tuple[str, ...] = ("target-cpu=", "target_cpu=")
_COMBINED_TARGET_CPU_PREFIXES: tuple[str, ...] = (
    "-Ctarget-cpu=",
    "-Ctarget_cpu=",
    "--codegen=target-cpu=",
    "--codegen=target_cpu=",
)
_PKG_CONFIG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z")
_PKG_CONFIG_VERSION_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)*\Z")
MIN_LIBURING_VERSION = "0.3"
_MIN_LIBURING_VERSION = MIN_LIBURING_VERSION
_BASH_UNQUOTED_SEPARATORS: tuple[str, ...] = (" ", "\t", "\n")
_MEMTOTAL_RE = re.compile(r"^MemTotal:\s+([0-9]+)\s*kB\s*$")
_PROC_MEMINFO = Path("/proc/meminfo")
_MAX_MEMINFO_BYTES = 256 * 1024
_MAX_MEMINFO_KB_DIGITS = 20
_MIN_TCG_TB_2G_RAM_BYTES = MIN_TCG_TB_2G_RAM_BYTES
_DEFAULT_TCG_TB_SIZE_MB = DEFAULT_TCG_TB_SIZE_MB


_HOST_RS_VMAPPLE_TCG_LINE = '(Profile::VmappleArm64, "tcg") => "tcg,thread=multi",'
_QEMU_RS_VIRTIO_BLOCK = (
    "        DiskController::Virtio => push(&[\n"
    '            "-object",\n'
    '            "iothread,id=io0",\n'
    '            "-drive",\n'
    '            &format!("{disk},discard=unmap"),\n'
    '            "-device",\n'
    '            "virtio-blk-pci,drive=disk,iothread=io0,addr=0x6",\n'
    "        ]),"
)
_QEMU_RS_VIRTIO_PATCHED_URING = (
    "        DiskController::Virtio => {\n"
    '            #[cfg(target_os = "linux")]\n'
    "            fn simbox_io_uring_usable(\n"
    "                extra_env: &std::collections::BTreeMap<String, String>,\n"
    "            ) -> bool {\n"
    "                let disabled = extra_env\n"
    '                    .get("REIMS_DISABLE_IO_URING")\n'
    "                    .map(String::as_str)\n"
    "                    .map_or_else(\n"
    '                        || std::env::var("REIMS_DISABLE_IO_URING").as_deref() == Ok("1"),\n'
    '                        |v| v == "1",\n'
    "                    );\n"
    "                if disabled {\n"
    "                    return false;\n"
    "                }\n"
    "                let mut params = [0u64; 15];\n"
    "                let fd = unsafe {\n"
    "                    libc::syscall(\n"
    "                        libc::SYS_io_uring_setup,\n"
    "                        1u32 as libc::c_uint,\n"
    "                        params.as_mut_ptr().cast::<libc::c_void>(),\n"
    "                    )\n"
    "                };\n"
    "                if fd >= 0 {\n"
    "                    unsafe { libc::close(fd as libc::c_int) };\n"
    "                    true\n"
    "                } else {\n"
    "                    false\n"
    "                }\n"
    "            }\n"
    '            #[cfg(not(target_os = "linux"))]\n'
    "            fn simbox_io_uring_usable(\n"
    "                _extra_env: &std::collections::BTreeMap<String, String>,\n"
    "            ) -> bool {\n"
    "                false\n"
    "            }\n"
    "            let use_uring =\n"
    "                ctx.host.os == Os::Linux && simbox_io_uring_usable(&c.extra_env);\n"
    '            let aio_opt = if use_uring { ",aio=io_uring" } else { "" };\n'
    "            push(&[\n"
    '                "-object",\n'
    '                "iothread,id=io0",\n'
    '                "-drive",\n'
    '                &format!("{disk},discard=unmap{aio_opt}"),\n'
    '                "-device",\n'
    '                "virtio-blk-pci,drive=disk,iothread=io0,num-queues=4,addr=0x6",\n'
    "            ]);\n"
    "        }"
)
_QEMU_RS_VIRTIO_PATCHED_NO_URING = (
    "        DiskController::Virtio => push(&[\n"
    '            "-object",\n'
    '            "iothread,id=io0",\n'
    '            "-drive",\n'
    '            &format!("{disk},discard=unmap"),\n'
    '            "-device",\n'
    '            "virtio-blk-pci,drive=disk,iothread=io0,num-queues=4,addr=0x6",\n'
    "        ]),"
)
_QEMU_RS_VMAPPLE_BLOCK = (
    "    push(&[\n"
    '        "-drive",\n'
    '        &format!("file={aux},if=pflash,format=raw"),\n'
    '        "-drive",\n'
    '        &format!("file={disk},if=pflash,format={format}"),\n'
    '        "-drive",\n'
    '        &format!("file={aux},if=none,id=aux,format=raw"),\n'
    '        "-drive",\n'
    '        &format!("file={disk},if=none,id=root,format={format}"),\n'
    '        "-device",\n'
    '        "vmapple-virtio-blk-pci,variant=aux,drive=aux",\n'
    '        "-device",\n'
    '        "vmapple-virtio-blk-pci,variant=root,drive=root",\n'
    "    ]);"
)
_QEMU_RS_VMAPPLE_PATCHED_URING = (
    "    let vmapple_aio_opt = {\n"
    '        #[cfg(target_os = "linux")]\n'
    "        fn simbox_io_uring_usable(\n"
    "            extra_env: &std::collections::BTreeMap<String, String>,\n"
    "        ) -> bool {\n"
    "            let disabled = extra_env\n"
    '                .get("REIMS_DISABLE_IO_URING")\n'
    "                .map(String::as_str)\n"
    "                .map_or_else(\n"
    '                    || std::env::var("REIMS_DISABLE_IO_URING").as_deref() == Ok("1"),\n'
    '                    |v| v == "1",\n'
    "                );\n"
    "            if disabled {\n"
    "                return false;\n"
    "            }\n"
    "            let mut params = [0u64; 15];\n"
    "            let fd = unsafe {\n"
    "                libc::syscall(\n"
    "                    libc::SYS_io_uring_setup,\n"
    "                    1u32 as libc::c_uint,\n"
    "                    params.as_mut_ptr().cast::<libc::c_void>(),\n"
    "                )\n"
    "            };\n"
    "            if fd >= 0 {\n"
    "                unsafe { libc::close(fd as libc::c_int) };\n"
    "                true\n"
    "            } else {\n"
    "                false\n"
    "            }\n"
    "        }\n"
    '        #[cfg(not(target_os = "linux"))]\n'
    "        fn simbox_io_uring_usable(\n"
    "            _extra_env: &std::collections::BTreeMap<String, String>,\n"
    "        ) -> bool {\n"
    "            false\n"
    "        }\n"
    "        if ctx.host.os == Os::Linux && simbox_io_uring_usable(&c.extra_env) {\n"
    '            ",aio=io_uring"\n'
    "        } else {\n"
    '            ""\n'
    "        }\n"
    "    };\n"
    "    push(&[\n"
    '        "-object",\n'
    '        "iothread,id=io0",\n'
    '        "-drive",\n'
    '        &format!("file={aux},if=pflash,format=raw"),\n'
    '        "-drive",\n'
    '        &format!("file={disk},if=pflash,format={format}"),\n'
    '        "-drive",\n'
    '        &format!("file={aux},if=none,id=aux,format=raw"),\n'
    '        "-drive",\n'
    "        &format!(\n"
    '            "file={disk},if=none,id=root,format={format}{vmapple_aio_opt},discard=unmap"\n'
    "        ),\n"
    '        "-device",\n'
    '        "vmapple-virtio-blk-pci,variant=aux,drive=aux",\n'
    '        "-device",\n'
    '        "vmapple-virtio-blk-pci,variant=root,drive=root,iothread=io0",\n'
    "    ]);"
)
_QEMU_RS_VMAPPLE_PATCHED_NO_URING = (
    "    push(&[\n"
    '        "-object",\n'
    '        "iothread,id=io0",\n'
    '        "-drive",\n'
    '        &format!("file={aux},if=pflash,format=raw"),\n'
    '        "-drive",\n'
    '        &format!("file={disk},if=pflash,format={format}"),\n'
    '        "-drive",\n'
    '        &format!("file={aux},if=none,id=aux,format=raw"),\n'
    '        "-drive",\n'
    '        &format!("file={disk},if=none,id=root,format={format},discard=unmap"),\n'
    '        "-device",\n'
    '        "vmapple-virtio-blk-pci,variant=aux,drive=aux",\n'
    '        "-device",\n'
    '        "vmapple-virtio-blk-pci,variant=root,drive=root,iothread=io0",\n'
    "    ]);"
)
_QEMU_RS_LEGACY_HDA_BLOCK = (
    "    if c.audio.enabled {\n"
    '        let sound = virtio_sound(vm, ctx, Some(("0x7", "0x8")));\n'
    "        push(&sound.iter().map(String::as_str).collect::<Vec<_>>());\n"
    "        // At ICH9's own slot for it.\n"
    '        push(&["-device", "ich9-intel-hda,id=hda,addr=0x1b"]);\n'
    '        push(&["-device", "hda-output,bus=hda.0,audiodev=snd0"]);\n'
    "    }"
)
_QEMU_RS_LEGACY_HDA_PATCHED = (
    "    if c.audio.enabled {\n"
    '        let sound = virtio_sound(vm, ctx, Some(("0x7", "0x8")));\n'
    "        push(&sound.iter().map(String::as_str).collect::<Vec<_>>());\n"
    '        if c.extra_env.get("REIMS_NO_LEGACY_HDA").map(String::as_str) != Some("1") {\n'
    "            // At ICH9's own slot for it.\n"
    '            push(&["-device", "ich9-intel-hda,id=hda,addr=0x1b"]);\n'
    '            push(&["-device", "hda-output,bus=hda.0,audiodev=snd0"]);\n'
    "        }\n"
    "    }"
)
_COMPANION_TOOLS: tuple[str, ...] = ("reims-vgpu-compile", "reims-restore", "reims-util")


def _trailing_backslash_count(text: str) -> int:
    """Count consecutive trailing backslashes at the end of ``text``."""
    count = 0
    idx = len(text) - 1
    while idx >= 0 and text[idx] == "\\":
        count += 1
        idx -= 1
    return count


def _ends_with_unescaped_separator(text: str) -> bool:
    """Return True if ``text`` ends with an unescaped bash separator."""
    if not text or text[-1] not in _BASH_UNQUOTED_SEPARATORS:
        return False
    return (_trailing_backslash_count(text[:-1]) % 2) == 0


def _append_configure_flags(configure_block: str, flags: Sequence[str]) -> str:
    """Append flags inside a bash `(...)` configure array while preserving formatting."""
    if not flags:
        return configure_block
    inner = configure_block[:-1]
    if "\n" in inner:
        before_last_nl, closing_indent = inner.rsplit("\n", 1)
        if closing_indent.strip(" \t") == "":
            flag_indent = "      "
            for line in reversed(before_last_nl.splitlines()):
                stripped = line.lstrip(" \t")
                if stripped and not stripped.startswith(("(", "#")):
                    flag_indent = line[: len(line) - len(stripped)]
                    break
            injected = "".join(f"{flag_indent}{flag}\n" for flag in flags)
            continuation_break = (
                "\n"
                if not flag_indent and (_trailing_backslash_count(before_last_nl) % 2) == 1
                else ""
            )
            return f"{before_last_nl}\n{continuation_break}{injected}{closing_indent})"
        sep = "" if _ends_with_unescaped_separator(inner) else " "
        return f"{inner}{sep}{' '.join(flags)})"
    sep = "" if inner == "(" or _ends_with_unescaped_separator(inner) else " "
    return f"{inner}{sep}{' '.join(flags)})"


_ANSI_C_SIMPLE_ESCAPES: dict[str, str] = {
    "a": "\a",
    "b": "\b",
    "e": "\x1b",
    "E": "\x1b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "'": "'",
    '"': '"',
    "?": "?",
}
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_OCT_DIGITS = frozenset("01234567")
_CMD_PREFIX_KEYWORDS = frozenset(
    {"if", "elif", "then", "else", "while", "until", "do", "!", "{", "time", "coproc"}
)


def _ansi_c_ctrl_char(ctrl: str) -> str | None:
    """Decode one ASCII Bash ANSI-C ``\\cX`` target character, or ``None`` if non-ASCII."""
    if len(ctrl) != 1 or ord(ctrl) >= 128:
        return None
    if ctrl == "?":
        return "\x7f"
    return chr(ord(ctrl.upper()) & 0x1F)


def _decode_ansi_c_escape(text: str, pos: int) -> tuple[str, int]:
    """Decode one Bash ANSI-C ``$'...'`` escape starting at ``text[pos] == '\\\\'``."""
    nxt = text[pos + 1]
    simple = _ANSI_C_SIMPLE_ESCAPES.get(nxt)
    if simple is not None:
        return simple, pos + 2
    if nxt in _OCT_DIGITS:
        end = pos + 2
        while end < len(text) and end < pos + 4 and text[end] in _OCT_DIGITS:
            end += 1
        return chr(int(text[pos + 1 : end], 8) & 0xFF), end
    if nxt in ("x", "u", "U"):
        max_digits = 2 if nxt == "x" else (4 if nxt == "u" else 8)
        start = pos + 2
        end = start
        while end < len(text) and end < start + max_digits and text[end] in _HEX_DIGITS:
            end += 1
        if end == start:
            return text[pos : pos + 2], pos + 2
        code = int(text[start:end], 16)
        if nxt == "x":
            return chr(code), end
        if code <= 0x10FFFF and not (0xD800 <= code <= 0xDFFF):
            return chr(code), end
        return text[pos:end], end
    if nxt == "c" and pos + 2 < len(text):
        ctrl = text[pos + 2]
        if ctrl == "\\" and pos + 3 < len(text):
            decoded = _ansi_c_ctrl_char(text[pos + 3])
            return (decoded if decoded is not None else text[pos : pos + 4]), pos + 4
        decoded = _ansi_c_ctrl_char(ctrl)
        return (decoded if decoded is not None else text[pos : pos + 3]), pos + 3
    return text[pos : pos + 2], pos + 2


def _advance_nested_case_word(
    nested: list[tuple[str, list[str], bool, bool]],
    kw: str | None,
) -> None:
    """Update nested ``case`` clause state after finishing one word inside ``$(...)``."""
    enclosing_q, case_stack, cmd_pos, is_arith = nested[-1]
    if is_arith:
        return
    if case_stack:
        state = case_stack[-1]
        if state == "word":
            case_stack[-1] = "in"
            cmd_pos = False
        elif state == "in":
            if kw == "in":
                case_stack[-1] = "pattern"
            cmd_pos = False
        elif state == "pattern":
            if kw == "esac":
                case_stack.pop()
                cmd_pos = False
        elif state == "body":
            if cmd_pos and kw == "esac":
                case_stack.pop()
                cmd_pos = False
            elif cmd_pos and kw == "case":
                case_stack.append("word")
                cmd_pos = False
            elif cmd_pos and kw in _CMD_PREFIX_KEYWORDS:
                cmd_pos = True
            else:
                cmd_pos = False
    elif cmd_pos and kw == "case":
        case_stack.append("word")
        cmd_pos = False
    elif cmd_pos and kw in _CMD_PREFIX_KEYWORDS:
        cmd_pos = True
    else:
        cmd_pos = False
    nested[-1] = (enclosing_q, case_stack, cmd_pos, False)


def _scan_configure_array(text: str, opening: int) -> tuple[int, list[tuple[int, int, str]]]:
    """Return the exclusive array end and source spans of its top-level shell words.

    Substitutions are opaque to flag detection. Save the enclosing quote,
    arithmetic-expansion flag, and nested ``case`` clause state on entry so
    command and arithmetic substitutions follow their own Bash syntax rules.
    """
    spans: list[tuple[int, int, str]] = []
    # Each nested frame is (enclosing_quote, case_stack, cmd_pos, is_arith).
    nested: list[tuple[str, list[str], bool, bool]] = []
    quote = ""
    start: int | None = None
    word: list[str] = []
    boundary = True
    # Track the current unquoted token inside a nested substitution for case/in/esac.
    nested_token: list[str] | None = []
    nested_word_seen = False

    def _finish_nested_word() -> None:
        nonlocal nested_token, nested_word_seen
        if nested and nested_word_seen:
            kw = "".join(nested_token) if nested_token is not None else None
            _advance_nested_case_word(nested, kw)
        nested_token = []
        nested_word_seen = False

    i = opening + 1
    while i < len(text):
        ch = text[i]
        if not quote:
            if not nested and text.startswith((";;", ";&"), i):
                break
            if nested and not nested[-1][3] and text.startswith((";;&", ";;", ";&"), i):
                _finish_nested_word()
                enclosing_q, case_stack, _, _ = nested[-1]
                if case_stack and case_stack[-1] == "body":
                    case_stack[-1] = "pattern"
                    nested[-1] = (enclosing_q, case_stack, False, False)
                    boundary = True
                    i += 3 if text.startswith(";;&", i) else 2
                    continue
                nested[-1] = (enclosing_q, case_stack, True, False)
                boundary = True
                i += 3 if text.startswith(";;&", i) else 2
                continue
            if ch in _BASH_UNQUOTED_SEPARATORS or ch == ")":
                if nested:
                    _finish_nested_word()
                elif start is not None:
                    spans.append((start, i, "".join(word)))
                    word.clear()
                    start = None
                if ch == ")":
                    if not nested:
                        return i + 1, spans
                    enclosing_q, case_stack, _, is_arith = nested[-1]
                    if (
                        not is_arith
                        and case_stack
                        and case_stack[-1] in ("pattern", "pattern_paren")
                    ):
                        case_stack[-1] = "body"
                        nested[-1] = (enclosing_q, case_stack, True, False)
                        boundary = True
                        i += 1
                        continue
                    quote, _, _, _ = nested.pop()
                    if nested:
                        nested_token = None
                        nested_word_seen = True
                elif ch == "\n" and nested and not nested[-1][3]:
                    enclosing_q, case_stack, _, _ = nested[-1]
                    if not case_stack or case_stack[-1] == "body":
                        nested[-1] = (enclosing_q, case_stack, True, False)
                boundary = ch != ")"
                i += 1
                continue
            if boundary and ch == "#" and not (nested and nested[-1][3]):
                newline = text.find("\n", i)
                if newline < 0:
                    break
                i = newline
                continue

        # A removed continuation cannot start a word or change whether # is literal.
        if quote in ("", '"') and text.startswith("\\\n", i):
            i += 2
            continue
        if not nested and start is None:
            start = i
        boundary = False
        if quote == "$'" and ch == "\\" and i + 1 < len(text):
            decoded, next_i = _decode_ansi_c_escape(text, i)
            if not nested:
                word.append(decoded)
            else:
                nested_token = None
                nested_word_seen = True
            i = next_i
            continue
        if ch == "\\" and quote not in ("'", "$'") and i + 1 < len(text):
            escaped = text[i + 1]
            if not quote or (quote == '"' and escaped in '"\\$`'):
                if not nested:
                    word.append(escaped)
                else:
                    nested_token = None
                    nested_word_seen = True
                i += 2
                continue
        if quote and ch == quote[-1]:
            quote = ""
        elif not quote and text.startswith("$'", i):
            quote = "$'"
            if nested:
                nested_token = None
                nested_word_seen = True
            i += 1
        elif not quote and ch in "'\"":
            quote = ch
            if nested:
                nested_token = None
                nested_word_seen = True
        elif quote in ("", '"') and ch == "`":
            # Legacy substitutions end at the first unescaped backtick.
            end = i + 1
            while end < len(text) and text[end] != "`":
                end += 2 if text[end] == "\\" else 1
            if end >= len(text):
                quote = "`"
                break
            i = end
            if not nested:
                word.append("`...`")
            else:
                nested_token = None
                nested_word_seen = True
        elif quote in ("", '"') and text.startswith("$((", i):
            if not nested:
                word.append("$(...)")
            nested.append((quote, [], False, True))
            nested.append(("", [], False, True))
            nested_token = []
            nested_word_seen = False
            quote = ""
            boundary = True
            i += 2
        elif (not quote and ch == "(") or (quote in ("", '"') and text.startswith("$(", i)):
            if not quote and ch == "(" and nested:
                if nested[-1][3]:
                    nested.append(("", [], False, True))
                    boundary = True
                    i += 1
                    continue
                _finish_nested_word()
                enclosing_q, case_stack, _, _ = nested[-1]
                if case_stack and case_stack[-1] == "pattern":
                    case_stack[-1] = "pattern_paren"
                    nested[-1] = (enclosing_q, case_stack, False, False)
                    boundary = True
                    i += 1
                    continue
            if not nested:
                # Keep the word nonliteral without exposing command arguments as flags.
                word.append("$(...)")
            nested.append((quote, [], True, False))
            nested_token = []
            nested_word_seen = False
            quote = ""
            boundary = True
            if ch == "$":
                i += 1
        elif not nested:
            word.append(ch)
        elif not quote and not nested[-1][3] and ch in ";&|<>":
            _finish_nested_word()
            if ch in ";&|":
                enclosing_q, case_stack, _, _ = nested[-1]
                if not case_stack or case_stack[-1] == "body":
                    nested[-1] = (enclosing_q, case_stack, True, False)
            boundary = True
        else:
            nested_word_seen = True
            if quote or nested[-1][3]:
                nested_token = None
            elif nested_token is not None:
                nested_token.append(ch)
        i += 1

    expected = quote[-1] if quote else ")"
    raise EngineInstallError(
        f"Unterminated QEMU_CONFIGURE array in scripts/install-ctl.sh "
        f"at line {text.count(chr(10), 0, opening) + 1}",
        hint=f"Check quotes, substitutions and the closing parenthesis. Expected {expected!r}.",
    )


def _scan_configure_block_spans(configure_block: str) -> list[tuple[int, int, str]]:
    """Scan a complete Bash configure array, returning (start, end, value) per word."""
    if not configure_block.startswith("("):
        raise EngineInstallError("Expected QEMU_CONFIGURE array opening '('")
    end, spans = _scan_configure_array(configure_block, 0)
    if end != len(configure_block):
        raise EngineInstallError("Unexpected text after QEMU_CONFIGURE array")
    return spans


def _patch_install_ctl_disable_spice(
    script_text: str,
    *,
    host_key: str | None = "Linux/x86_64",
) -> tuple[str, bool]:
    """Patch host_key's QEMU_CONFIGURE in scripts/install-ctl.sh to disable SPICE server."""
    target_label = host_key or f"{platform.system()}/{platform.machine()}"
    match = _find_qemu_configure_block(script_text, host_key=host_key)
    if match is None:
        raise EngineInstallError(
            f"Could not locate {target_label} QEMU_CONFIGURE=(...) block in scripts/install-ctl.sh",
            hint="Upstream reims-vgpu scripts/install-ctl.sh format may have changed.",
        )

    prefix = match.group(1)
    configure_block = match.group(2)
    spans = _scan_configure_block_spans(configure_block)
    tokens = [value for _, _, value in spans]
    if _configure_tri_state_flag(tokens, "--disable-spice", "--enable-spice") is True:
        return script_text, False

    has_protocol = "--enable-spice-protocol" in tokens
    pieces: list[str] = []
    cursor = 0
    for start, end, value in spans:
        if value == "--enable-spice":
            pieces.append(configure_block[cursor:start])
            pieces.append("--disable-spice")
            if not has_protocol:
                pieces.append(" --enable-spice-protocol")
                has_protocol = True
            cursor = end
    if pieces:
        pieces.append(configure_block[cursor:])
        new_block = "".join(pieces)
    else:
        new_block = _append_configure_flags(configure_block, ["--disable-spice"])

    patched = script_text[: match.start()] + prefix + new_block + script_text[match.end() :]
    return patched, patched != script_text


def _detect_host_ram_bytes() -> int | None:
    """Return total host RAM in bytes from /proc/meminfo, or None if unavailable."""
    try:
        with _PROC_MEMINFO.open("rb") as fh:
            raw = fh.read(_MAX_MEMINFO_BYTES).decode("utf-8", errors="replace")
        for line in raw.splitlines():
            match = _MEMTOTAL_RE.match(line.strip())
            if match:
                kb_token = match.group(1)
                if len(kb_token) > _MAX_MEMINFO_KB_DIGITS:
                    return None
                kib = int(kb_token)
                return kib * 1024 if kib > 0 else None
    except (OSError, ValueError):
        return None
    return None


def _has_unsafe_pkg_config_chars(value: str) -> bool:
    """Return True if value contains control chars or any whitespace.

    QEMU's configure writes ``${PKG_CONFIG}`` unquoted into Meson's executable array,
    so any path containing whitespace or control characters cannot be safely shared
    between the host probe and QEMU/Meson configure.
    """
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value)


def _has_path_separator(value: str) -> bool:
    return "/" in value or (os.sep != "/" and os.sep in value)


def _is_executable_file(path: str | Path) -> bool:
    try:
        return os.path.isfile(path) and os.access(path, os.X_OK)
    except (OSError, ValueError):
        return False


def _which_in_path(cmd: str, path: str | None) -> str | None:
    """Resolve a bare command name via ``shutil.which``, supporting 1-arg test stubs."""
    which_fn = shutil.which
    if path is None:
        return which_fn(cmd)
    if path == "":
        return None
    try:
        return which_fn(cmd, path=path)
    except TypeError:
        return which_fn(cmd)


def _normalize_search_path(
    raw_path: str,
    get_anchor: Callable[[], Path | None],
) -> str | None:
    """Absolutize relative (and empty/CWD) ``PATH`` entries against ``get_anchor``."""
    if not raw_path:
        return ""
    parts = raw_path.split(os.pathsep)
    normalized: list[str] = []
    for entry in parts:
        if entry and os.path.isabs(entry):
            normalized.append(entry)
            continue
        resolved_anchor = get_anchor()
        if resolved_anchor is None:
            return None
        normalized.append(str(resolved_anchor / entry) if entry else str(resolved_anchor))
    return os.pathsep.join(normalized)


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
    anchor: Path | None = None

    def _get_anchor() -> Path | None:
        nonlocal anchor
        if anchor is None:
            try:
                anchor = (base_dir if base_dir is not None else Path.cwd()).absolute()
            except OSError:
                return None
        return anchor

    raw_pkg_config = env.get("PKG_CONFIG", "")
    if raw_pkg_config:
        if _has_unsafe_pkg_config_chars(raw_pkg_config):
            return None, False
        if _has_path_separator(raw_pkg_config):
            if Path(raw_pkg_config).is_absolute():
                return raw_pkg_config, False
            resolved_anchor = _get_anchor()
            if resolved_anchor is None:
                return None, False
            candidate = resolved_anchor / raw_pkg_config
            candidate_str = str(candidate)
            if _has_unsafe_pkg_config_chars(candidate_str):
                return None, False
            if require_executable_relative and not _is_executable_file(candidate):
                return None, False
            return candidate_str, True
        cmd = raw_pkg_config
    else:
        cmd = "pkg-config"

    if "PATH" in env:
        search_path = _normalize_search_path(env["PATH"], _get_anchor)
        if not search_path:
            return None, False
    else:
        search_path = os.defpath

    resolved = _which_in_path(cmd, search_path)
    if not resolved:
        return None, False
    if not os.path.isabs(resolved):
        resolved_anchor = _get_anchor()
        if resolved_anchor is None:
            return None, False
        resolved = str(resolved_anchor / resolved)
    if _has_unsafe_pkg_config_chars(resolved):
        return None, False
    return resolved, True


def _normalize_pkg_config_env(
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

    anchor: Path | None = None

    def _get_anchor() -> Path | None:
        nonlocal anchor
        if anchor is None:
            try:
                anchor = (base_dir if base_dir is not None else Path.cwd()).absolute()
            except OSError:
                return None
        return anchor

    for var_name in ("PKG_CONFIG_PATH", "PKG_CONFIG_LIBDIR"):
        raw = env.get(var_name)
        if not raw:
            continue
        parts = raw.split(os.pathsep)
        changed = False
        normalized: list[str] = []
        for entry in parts:
            if not entry or os.path.isabs(entry):
                normalized.append(entry)
                continue
            resolved_anchor = _get_anchor()
            if resolved_anchor is None:
                return
            normalized.append(str(resolved_anchor / entry))
            changed = True
        if changed:
            env[var_name] = os.pathsep.join(normalized)


def _pkg_config_exists(
    pkg: str,
    *,
    min_version: str | None = None,
    env: Mapping[str, str] | None = None,
) -> bool:
    """Return True if ``${PKG_CONFIG:-pkg-config}`` confirms ``pkg`` (>= ``min_version``) exists."""
    if not isinstance(pkg, str) or not _PKG_CONFIG_NAME_RE.match(pkg):
        return False
    if min_version is not None:
        if not isinstance(min_version, str) or not _PKG_CONFIG_VERSION_RE.match(min_version):
            return False
        probe_flag = f"--atleast-version={min_version}"
    else:
        probe_flag = "--exists"
    probe_env = dict(os.environ if env is None else env)
    probe_env["LC_ALL"] = "C"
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


def _tokenize_configure_block(configure_block: str) -> list[str]:
    """Tokenize the interior of a bash `QEMU_CONFIGURE=(...)` array."""
    wrapped = (
        configure_block
        if configure_block.startswith("(") and configure_block.endswith(")")
        else f"({configure_block})"
    )
    return [value for _, _, value in _scan_configure_block_spans(wrapped)]


def _configure_tri_state_flag(
    tokens: Sequence[str],
    enable_flag: str,
    disable_flag: str,
) -> bool | None:
    """Return True if enable_flag wins, False if disable_flag wins, or None if neither is set."""
    state: bool | None = None
    for tok in tokens:
        if tok == enable_flag:
            state = True
        elif tok == disable_flag:
            state = False
    return state


def _configure_has_march(tokens: Sequence[str], *, native_only: bool = False) -> bool:
    """Return True if configure tokens specify `-march=...` (or last `-march=` is `native`)."""
    last_march: str | None = None
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok.startswith("--extra-cflags="):
            for match in _MARCH_FLAG_RE.finditer(tok.split("=", 1)[1]):
                last_march = match.group(1)
        elif tok == "--extra-cflags" and idx + 1 < len(tokens):
            idx += 1
            for match in _MARCH_FLAG_RE.finditer(tokens[idx]):
                last_march = match.group(1)
        else:
            for match in _MARCH_FLAG_RE.finditer(tok):
                last_march = match.group(1)
        idx += 1
    if native_only:
        return last_march == "native"
    return last_march is not None


def _detect_install_ctl_host_key() -> str | None:
    """Map the current build host (OS, arch) to its scripts/install-ctl.sh case label."""
    system = platform.system()
    machine = platform.machine().lower()
    if system == "Linux":
        if machine in ("x86_64", "amd64"):
            return "Linux/x86_64"
        if machine in ("aarch64", "arm64"):
            return "Linux/aarch64"
    elif system == "Darwin" and machine in ("arm64", "aarch64"):
        return "Darwin/arm64"
    return None


def _find_qemu_configure_block(
    script_text: str,
    host_key: str | None = "Linux/x86_64",
) -> re.Match[str] | None:
    """Locate the QEMU_CONFIGURE=(...) block for host_key in scripts/install-ctl.sh."""
    if not host_key:
        return None
    prefix = rf"(^[ \t]*{re.escape(host_key)}\){_CASE_ARM_BODY_RE}^[ \t]*QEMU_CONFIGURE=)"
    flags = re.DOTALL | re.MULTILINE
    match = re.search(prefix + r"(?=\()", script_text, flags)
    if match is None:
        return None
    end, _ = _scan_configure_array(script_text, match.end())
    # Preserve the Match API, limiting group 2 to the span already scanned.
    return re.compile(prefix + r"(\(.*\))", flags).fullmatch(script_text, match.start(), end)


def _patch_install_ctl_perf_flags(
    script_text: str,
    *,
    disable_qom_cast_debug: bool = True,
    enable_io_uring: bool = False,
    native_march: bool = False,
    host_key: str | None = "Linux/x86_64",
) -> tuple[str, bool]:
    """Inject missing performance configure flags into the host's QEMU_CONFIGURE=(...)."""
    if not isinstance(disable_qom_cast_debug, bool):
        raise EngineInstallError(
            f"disable_qom_cast_debug must be a bool, got {disable_qom_cast_debug!r}"
        )
    if not isinstance(enable_io_uring, bool):
        raise EngineInstallError(f"enable_io_uring must be a bool, got {enable_io_uring!r}")
    if not isinstance(native_march, bool):
        raise EngineInstallError(f"native_march must be a bool, got {native_march!r}")

    if not (disable_qom_cast_debug or enable_io_uring or native_march):
        return script_text, False

    match = _find_qemu_configure_block(script_text, host_key=host_key)
    if match is None:
        return script_text, False

    prefix = match.group(1)
    configure_block = match.group(2)
    tokens = _tokenize_configure_block(configure_block)

    missing_flags: list[str] = []
    if (
        disable_qom_cast_debug
        and _configure_tri_state_flag(
            tokens,
            "--disable-qom-cast-debug",
            "--enable-qom-cast-debug",
        )
        is not True
    ):
        missing_flags.append("--disable-qom-cast-debug")
    if (
        enable_io_uring
        and _configure_tri_state_flag(
            tokens,
            "--enable-linux-io-uring",
            "--disable-linux-io-uring",
        )
        is not True
    ):
        missing_flags.append("--enable-linux-io-uring")
    if native_march and not _configure_has_march(tokens):
        # Never inject -O3 or --enable-lto: empirical Zen 3 benchmarks showed L1i bloat
        # slows ARM64 TCG boot by +4.7% and QMP latency by +35%.
        missing_flags.append("'--extra-cflags=-march=native'")

    if not missing_flags:
        return script_text, False

    new_block = _append_configure_flags(configure_block, missing_flags)
    patched = script_text[: match.start()] + prefix + new_block + script_text[match.end() :]
    return patched, patched != script_text


def _patch_reims_ctl_tcg_tb_size(
    host_rs_text: str,
    tb_size_mb: int = _DEFAULT_TCG_TB_SIZE_MB,
) -> tuple[str, bool]:
    """Patch crates/reims-ctl/src/host.rs to raise VmappleArm64 TCG TB cache size."""
    if (
        isinstance(tb_size_mb, bool)
        or not isinstance(tb_size_mb, int)
        or not (64 <= tb_size_mb <= 16384)
    ):
        display = (
            f"<int ({tb_size_mb.bit_length()} bits)>"
            if isinstance(tb_size_mb, int)
            and not isinstance(tb_size_mb, bool)
            and tb_size_mb.bit_length() > 1024
            else repr(tb_size_mb)
        )
        raise EngineInstallError(
            f"tb_size_mb must be an integer between 64 and 16384, got {display}"
        )
    replacement = f'(Profile::VmappleArm64, "tcg") => "tcg,thread=multi,tb-size={tb_size_mb}",'
    if replacement in host_rs_text or _HOST_RS_VMAPPLE_TCG_LINE not in host_rs_text:
        return host_rs_text, False
    patched = host_rs_text.replace(_HOST_RS_VMAPPLE_TCG_LINE, replacement, 1)
    return patched, patched != host_rs_text


def _apply_exact_qemu_rs_block(
    text: str,
    original: str,
    target: str,
    *,
    label: str,
) -> tuple[str, bool]:
    """Replace an exact anchor block once, or confirm the exact target is already present."""
    orig_hits = text.count(original)
    if orig_hits == 1:
        return text.replace(original, target, 1), True
    if orig_hits == 0:
        target_hits = text.count(target)
        if target_hits == 1:
            return text, False
    raise EngineInstallError(
        f"Could not uniquely locate {label} anchor in crates/reims-ctl/src/qemu.rs "
        f"(found {orig_hits} match(es))",
        hint=(
            "Upstream reims-vgpu crates/reims-ctl/src/qemu.rs format may have changed; "
            "re-run with --no-optimize-tcg."
        ),
    )


def _patch_reims_ctl_qemu_rs(
    qemu_rs_text: str,
    *,
    io_uring_enabled: bool = False,
) -> QemuRsPatchResult:
    """Patch crates/reims-ctl/src/qemu.rs for virtio multiqueue/io_uring, vmapple iothread, HDA."""
    if not isinstance(io_uring_enabled, bool):
        raise EngineInstallError(f"io_uring_enabled must be a bool, got {io_uring_enabled!r}")

    virtio_target = (
        _QEMU_RS_VIRTIO_PATCHED_URING if io_uring_enabled else _QEMU_RS_VIRTIO_PATCHED_NO_URING
    )
    vmapple_target = (
        _QEMU_RS_VMAPPLE_PATCHED_URING if io_uring_enabled else _QEMU_RS_VMAPPLE_PATCHED_NO_URING
    )

    working = qemu_rs_text
    working, virtio_changed = _apply_exact_qemu_rs_block(
        working,
        _QEMU_RS_VIRTIO_BLOCK,
        virtio_target,
        label="q35 DiskController::Virtio",
    )
    working, vmapple_changed = _apply_exact_qemu_rs_block(
        working,
        _QEMU_RS_VMAPPLE_BLOCK,
        vmapple_target,
        label="vmapple root block device",
    )
    working, hda_changed = _apply_exact_qemu_rs_block(
        working,
        _QEMU_RS_LEGACY_HDA_BLOCK,
        _QEMU_RS_LEGACY_HDA_PATCHED,
        label="q35 legacy HDA audio",
    )
    changed = virtio_changed or vmapple_changed or hda_changed
    return QemuRsPatchResult(
        patched_text=working,
        changed=changed,
        qemu_storage_tuned=True,
        virtio_io_uring_patched=io_uring_enabled,
        vmapple_iothread_patched=True,
        legacy_hda_gated=True,
    )


def _append_native_rustflags(existing: str | None) -> str:
    """Append `-C target-cpu=native` to RUSTFLAGS unless target-cpu is already set."""
    raw = (existing or "").strip()
    if _RUSTFLAGS_TARGET_CPU_RE.search(raw):
        return raw
    return f"{raw} -C target-cpu=native".strip()


def _encoded_rustflags_has_target_cpu(tokens: Sequence[str]) -> bool:
    for idx, tok in enumerate(tokens):
        if tok.startswith(_COMBINED_TARGET_CPU_PREFIXES):
            return True
        if (
            tok in ("-C", "--codegen")
            and idx + 1 < len(tokens)
            and tokens[idx + 1].startswith(_TARGET_CPU_PREFIXES)
        ):
            return True
    return False


def _extract_target_cpu_from_tokens(tokens: Sequence[str]) -> str | None:
    """Return the effective rustc target-cpu value from a flag token sequence, or None."""
    last_cpu: str | None = None
    for idx, tok in enumerate(tokens):
        matched_prefix = next(
            (prefix for prefix in _COMBINED_TARGET_CPU_PREFIXES if tok.startswith(prefix)),
            None,
        )
        if matched_prefix is not None:
            last_cpu = tok[len(matched_prefix) :]
        elif tok in ("-C", "--codegen") and idx + 1 < len(tokens):
            nxt = tokens[idx + 1]
            for prefix in _TARGET_CPU_PREFIXES:
                if nxt.startswith(prefix):
                    last_cpu = nxt[len(prefix) :]
                    break
    return last_cpu


_derive_native_cpu = derive_native_cpu


def _rust_env_targets_native_cpu(env: Mapping[str, str]) -> bool | None:
    """Return True/False if Cargo env flags deterministically control target-cpu, else None.

    Cargo ignores ``RUSTFLAGS`` and ``.cargo/config.toml`` whenever
    ``CARGO_ENCODED_RUSTFLAGS`` is present (even if empty). A non-empty ``RUSTFLAGS`` also
    overrides config files. When neither overrides config, Cargo may still read
    ``[build].rustflags`` from config, so return ``None`` (unknown).
    """
    if "CARGO_ENCODED_RUSTFLAGS" in env:
        encoded = env["CARGO_ENCODED_RUSTFLAGS"]
        tokens = encoded.split("\x1f") if encoded else []
        return _extract_target_cpu_from_tokens(tokens) == "native"
    rustflags = env.get("RUSTFLAGS")
    if rustflags is not None and rustflags.strip():
        return _extract_target_cpu_from_tokens(rustflags.split()) == "native"
    return None


def _append_native_encoded_rustflags(existing: str) -> str:
    """Append `-C\\x1ftarget-cpu=native` to CARGO_ENCODED_RUSTFLAGS unless target-cpu is set."""
    if not existing:
        return "-C\x1ftarget-cpu=native"
    tokens = existing.split("\x1f")
    if _encoded_rustflags_has_target_cpu(tokens):
        return existing
    return f"{existing}\x1f-C\x1ftarget-cpu=native"


detect_host_ram_bytes = _detect_host_ram_bytes
pkg_config_exists = _pkg_config_exists
patch_install_ctl_disable_spice = _patch_install_ctl_disable_spice
patch_install_ctl_perf_flags = _patch_install_ctl_perf_flags
patch_reims_ctl_tcg_tb_size = _patch_reims_ctl_tcg_tb_size
patch_reims_ctl_qemu_rs = _patch_reims_ctl_qemu_rs
normalize_pkg_config_env = _normalize_pkg_config_env
derive_native_cpu = _derive_native_cpu
rust_env_targets_native_cpu = _rust_env_targets_native_cpu
append_native_rustflags = _append_native_rustflags
append_native_encoded_rustflags = _append_native_encoded_rustflags
detect_install_ctl_host_key = _detect_install_ctl_host_key
find_qemu_configure_block = _find_qemu_configure_block
tokenize_configure_block = _tokenize_configure_block
configure_tri_state_flag = _configure_tri_state_flag
configure_has_march = _configure_has_march

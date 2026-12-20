"""Strict parser and Rust-source sync helpers for native v0.2.x CLI commands in docs tests."""

from __future__ import annotations

import argparse
import re
from collections.abc import Sequence
from pathlib import Path

from simbox.cli import build_parser

REPO_ROOT = Path(__file__).resolve().parents[1]
SIMBOX_RS = REPO_ROOT / "crates" / "simbox-cli" / "src" / "simbox.rs"
MCP_RS = REPO_ROOT / "crates" / "simbox-cli" / "src" / "mcp.rs"

NATIVE_VERBS: frozenset[str] = frozenset(
    {
        "snap",
        "fork",
        "chaos",
        "diff",
        "equiv",
        "bisect",
        "shrink",
        "mcp",
        "init-spec",
        "help",
    }
)
NATIVE_VERIFY_FLAGS: frozenset[str] = frozenset({"--world", "--spec-sha256", "--before"})

_BASE_GROUP_BOUNDARIES: frozenset[str] = frozenset(
    {
        "old",
        "new",
        "cmd",
        "json",
        "from",
        "seed",
        "spec",
        "spec-sha256",
        "trace",
        "retries",
    }
)
_CHAOS_BOUNDARIES: frozenset[str] = frozenset(
    {
        "upstream",
        "fault",
        "path-prefix",
        "method",
        "count",
        "seed",
        "epoch-ms",
    }
)


def extract_native_dispatch_from_rust() -> tuple[set[str], set[str]]:
    """Extract the native verb set and verify trigger flags from crates/simbox-cli/src/simbox.rs."""
    src = SIMBOX_RS.read_text(encoding="utf-8")
    fn_match = re.search(
        r"fn native\(verb: &str, args: &\[OsString\]\) -> bool \{(?P<body>.*?)\n    \}",
        src,
        re.DOTALL,
    )
    assert fn_match is not None, "Could not locate fn native(...) in simbox.rs"
    body = fn_match.group("body")
    verbs_match = re.search(r"matches!\(\s*verb,(?P<verbs>.*?)\)", body, re.DOTALL)
    assert verbs_match is not None, "Could not locate verb match arm in simbox.rs"
    verbs = set(re.findall(r'"([a-z0-9-]+)"', verbs_match.group("verbs")))
    verify_match = re.search(r"Some\((?P<flags>[^)]+)\)", body, re.DOTALL)
    assert verify_match is not None, "Could not locate verify trigger flags in simbox.rs"
    verify_flags = set(re.findall(r'"(--[a-z0-9-]+)"', verify_match.group("flags")))
    return verbs, verify_flags


def extract_mcp_tool_names_from_rust() -> list[str]:
    """Extract the exact ordered MCP tool list from crates/simbox-cli/src/mcp.rs."""
    src = MCP_RS.read_text(encoding="utf-8")
    fn_match = re.search(r"fn tools\(\) -> Value \{(?P<body>.*?)\n\}", src, re.DOTALL)
    assert fn_match is not None, "Could not locate fn tools() in mcp.rs"
    return re.findall(r'tool\(\s*"([a-z0-9_]+)"', fn_match.group("body"))


def is_native_simbox_argv(argv: Sequence[str]) -> bool:
    """Mirror crates/simbox-cli/src/simbox.rs dispatch for native vs Python subcommands."""
    verb = next((tok for tok in argv if not tok.startswith("-")), None)
    if verb is None:
        return False
    if verb in NATIVE_VERBS:
        return True
    if verb == "verify":
        return any(tok.split("=", 1)[0] in NATIVE_VERIFY_FLAGS for tok in argv)
    return False


def _expand_native_argv(argv: Sequence[str]) -> list[str]:
    """Mirror crates/simbox-cli/src/lib.rs multi-token --old/--new/--cmd expansion."""
    verb = next((tok for tok in argv if tok != "--json"), None)
    boundaries = set(_BASE_GROUP_BOUNDARIES)
    if verb == "chaos":
        boundaries.update(_CHAOS_BOUNDARIES)

    out: list[str] = []
    idx = 0
    while idx < len(argv):
        arg = argv[idx]
        if arg in {"--old", "--new", "--cmd"}:
            idx += 1
            empty = True
            while idx < len(argv):
                nxt = argv[idx]
                if nxt.startswith("--"):
                    opt_name = nxt[2:].split("=", 1)[0]
                    if opt_name in boundaries:
                        break
                out.append(f"{arg}={nxt}")
                idx += 1
                empty = False
            if empty:
                out.append(arg)
            continue
        out.append(arg)
        idx += 1
    return out


def build_native_parser() -> argparse.ArgumentParser:
    """Build a strict argparse mirror of crates/simbox-cli/src/lib.rs."""
    json_parent = argparse.ArgumentParser(add_help=False)
    json_parent.add_argument("--json", action="store_true", default=False)

    root = argparse.ArgumentParser(prog="simbox", parents=[json_parent])
    sub = root.add_subparsers(dest="command", required=True)

    snap = sub.add_parser("snap", parents=[json_parent])
    snap.add_argument("world")
    snap.add_argument("--epoch-ms", type=int, default=0)

    fork = sub.add_parser("fork", parents=[json_parent])
    fork.add_argument("digest")
    fork.add_argument("--label", required=True)

    chaos = sub.add_parser("chaos", parents=[json_parent])
    chaos.add_argument("--upstream", required=True)
    chaos.add_argument("--fault", choices=("drop_after_commit",), default="drop_after_commit")
    chaos.add_argument("--path-prefix", default="/")
    chaos.add_argument("--method", default="POST")
    chaos.add_argument("--count", type=int, default=1)
    chaos.add_argument("--seed", type=int, default=0)
    chaos.add_argument("--epoch-ms", type=int, default=0)
    chaos.add_argument("--cmd", action="append", required=True)

    diff = sub.add_parser("diff", parents=[json_parent])
    diff.add_argument("world_a")
    diff.add_argument("world_b")

    verify = sub.add_parser("verify", parents=[json_parent])
    verify.add_argument("--spec", required=True)
    verify.add_argument("--spec-sha256", default=None)
    verify.add_argument("--world", required=True)
    verify.add_argument("--before", default=None)

    equiv = sub.add_parser("equiv", parents=[json_parent])
    equiv.add_argument("--from", dest="from_world", required=True)
    equiv.add_argument("--old", action="append", required=True)
    equiv.add_argument("--new", action="append", required=True)
    equiv.add_argument("--spec", default=None)
    equiv.add_argument("--spec-sha256", default=None)
    equiv.add_argument("--seed", type=int, default=0)

    shrink = sub.add_parser("shrink", parents=[json_parent])
    shrink.add_argument("--trace", required=True)
    shrink.add_argument("--cmd", action="append", required=True)
    shrink.add_argument("--retries", type=int, default=1)

    bisect = sub.add_parser("bisect", parents=[json_parent])
    bisect.add_argument("--history", required=True)
    bisect.add_argument("--spec", required=True)
    bisect.add_argument("--spec-sha256", default=None)

    init_spec = sub.add_parser("init-spec", parents=[json_parent])
    init_spec.add_argument("file", nargs="?", default="example.simspec")

    sub.add_parser("mcp", parents=[json_parent])

    help_cmd = sub.add_parser("help", parents=[json_parent])
    help_cmd.add_argument("topic", nargs="?")

    return root


def parse_simbox_argv(
    argv: Sequence[str],
    *,
    python_parser: argparse.ArgumentParser | None = None,
    native_parser: argparse.ArgumentParser | None = None,
) -> argparse.Namespace:
    """Parse ``simbox`` argv using the exact Rust-vs-Python dispatch rule."""
    if is_native_simbox_argv(argv):
        parser = build_native_parser() if native_parser is None else native_parser
        parsed = parser.parse_args(_expand_native_argv(argv))
        if parsed.command == "equiv" and parsed.spec is None and parsed.spec_sha256 is not None:
            parser.error("--spec-sha256 requires --spec")
        if parsed.command == "shrink" and not (1 <= parsed.retries <= 10):
            parser.error("--retries must be between 1 and 10")
        if parsed.command == "chaos" and parsed.count < 1:
            parser.error("--count must be >= 1")
        return parsed
    parser = build_parser() if python_parser is None else python_parser
    return parser.parse_args(list(argv))

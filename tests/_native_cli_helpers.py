"""Strict parser and Rust-source sync helpers for native v0.2.x CLI commands in docs tests."""

from __future__ import annotations

import argparse
import ipaddress
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from simbox.cli import build_parser

REPO_ROOT = Path(__file__).resolve().parents[1]
SIMBOX_RS = REPO_ROOT / "crates" / "simbox-cli" / "src" / "simbox.rs"
MCP_RS = REPO_ROOT / "crates" / "simbox-cli" / "src" / "mcp.rs"

NATIVE_VERBS: frozenset[str] = frozenset(
    {
        "snap",
        "recover-staging",
        "fork",
        "chaos",
        "diff",
        "equiv",
        "bisect",
        "shrink",
        "mcp",
        "driver",
        "play",
        "init-spec",
        "help",
    }
)
NATIVE_VERIFY_FLAGS: frozenset[str] = frozenset({"--world", "--spec-sha256", "--before"})
NATIVE_HELP_TOPICS: frozenset[str] = NATIVE_VERBS | {"verify"}

_I64_MIN = -(1 << 63)
_I64_MAX = (1 << 63) - 1
_U64_MAX = (1 << 64) - 1
_U32_MAX = (1 << 32) - 1
_INT_RE = re.compile(r"^[+-]?[0-9]+\Z")
_UINT_RE = re.compile(r"^[0-9]+\Z")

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


class _StoreTrueOnceAction(argparse.Action):
    """Reject duplicate boolean flags across root and subcommand parsers, matching Clap."""

    def __init__(self, option_strings: Sequence[str], dest: str, **kwargs: Any) -> None:
        super().__init__(option_strings=option_strings, dest=dest, nargs=0, **kwargs)

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        seen_attr = f"_seen_{self.dest}"
        if getattr(namespace, seen_attr, False):
            parser.error(f"argument {option_string or self.dest} cannot be used multiple times")
        setattr(namespace, seen_attr, True)
        setattr(namespace, self.dest, True)


class _StoreOnceAction(argparse.Action):
    """Reject duplicate occurrences of scalar flags, matching Clap's default ArgAction::Set."""

    def __call__(
        self,
        parser: argparse.ArgumentParser,
        namespace: argparse.Namespace,
        values: Any,
        option_string: str | None = None,
    ) -> None:
        seen_attr = f"_seen_{self.dest}"
        if getattr(namespace, seen_attr, False):
            parser.error(f"argument {option_string or self.dest} cannot be used multiple times")
        setattr(namespace, seen_attr, True)
        setattr(namespace, self.dest, values)


def _parse_i64(raw: str) -> int:
    if not _INT_RE.match(raw):
        raise argparse.ArgumentTypeError(f"invalid i64 integer: {raw!r}")
    val = int(raw, 10)
    if not (_I64_MIN <= val <= _I64_MAX):
        raise argparse.ArgumentTypeError(f"i64 out of range: {raw!r}")
    return val


def _parse_u64(raw: str) -> int:
    if not _UINT_RE.match(raw):
        raise argparse.ArgumentTypeError(f"invalid u64 integer: {raw!r}")
    val = int(raw, 10)
    if not (0 <= val <= _U64_MAX):
        raise argparse.ArgumentTypeError(f"u64 out of range: {raw!r}")
    return val


def _parse_u32(raw: str) -> int:
    if not _UINT_RE.match(raw):
        raise argparse.ArgumentTypeError(f"invalid u32 integer: {raw!r}")
    val = int(raw, 10)
    if not (0 <= val <= _U32_MAX):
        raise argparse.ArgumentTypeError(f"u32 out of range: {raw!r}")
    return val


def _parse_socket_addr(raw: str) -> str:
    """Validate Rust loopback std::net::SocketAddr syntax with a nonzero port."""
    if raw.startswith("["):
        host_part, sep, port_str = raw[1:].partition("]:")
        if not sep:
            raise argparse.ArgumentTypeError(f"invalid IPv6 SocketAddr: {raw!r}")
        if "%" in host_part:
            ip_part, _, scope_str = host_part.partition("%")
            if not _UINT_RE.match(scope_str) or not (0 <= int(scope_str, 10) <= _U32_MAX):
                raise argparse.ArgumentTypeError(f"invalid IPv6 scope ID: {raw!r}")
        else:
            ip_part = host_part
        try:
            ipv6 = ipaddress.IPv6Address(ip_part)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"invalid IPv6 SocketAddr: {raw!r}") from exc
        # Rust IpAddr::is_loopback() matches only ::1 for IPv6 (not ::ffff:127.0.0.1).
        if ipv6 != ipaddress.IPv6Address("::1"):
            raise argparse.ArgumentTypeError(f"upstream must be a loopback address: {raw!r}")
    else:
        host_part, sep, port_str = raw.rpartition(":")
        if not sep:
            raise argparse.ArgumentTypeError(f"invalid SocketAddr: {raw!r}")
        try:
            ipv4 = ipaddress.IPv4Address(host_part)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(f"invalid IPv4 SocketAddr: {raw!r}") from exc
        if not ipv4.is_loopback:
            raise argparse.ArgumentTypeError(f"upstream must be a loopback address: {raw!r}")
    if not _UINT_RE.match(port_str):
        raise argparse.ArgumentTypeError(f"invalid port in SocketAddr: {raw!r}")
    port = int(port_str, 10)
    if not (1 <= port <= 65535):
        raise argparse.ArgumentTypeError(f"port out of range in SocketAddr: {raw!r}")
    return raw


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
        return any(
            tok.split("=", 1)[0] in NATIVE_VERIFY_FLAGS
            or (tok.startswith("--spec=") and tok.endswith(".simspec"))
            or (i > 0 and argv[i - 1] == "--spec" and tok.endswith(".simspec"))
            for i, tok in enumerate(argv)
        )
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
    json_parent = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    json_parent.add_argument("--json", action=_StoreTrueOnceAction, default=argparse.SUPPRESS)

    root = argparse.ArgumentParser(prog="simbox", parents=[json_parent], allow_abbrev=False)
    sub = root.add_subparsers(dest="command", required=True)

    def _add(name: str) -> argparse.ArgumentParser:
        return sub.add_parser(name, parents=[json_parent], allow_abbrev=False)

    _add("recover-staging")
    snap = _add("snap")
    snap.add_argument("world")
    snap.add_argument("--epoch-ms", type=_parse_i64, action=_StoreOnceAction, default=0)

    fork = _add("fork")
    fork.add_argument("digest")
    fork.add_argument("--label", action=_StoreOnceAction, required=True)

    chaos = _add("chaos")
    chaos.add_argument(
        "--upstream", type=_parse_socket_addr, action=_StoreOnceAction, required=True
    )
    chaos.add_argument(
        "--fault",
        choices=("drop_after_commit",),
        action=_StoreOnceAction,
        default="drop_after_commit",
    )
    chaos.add_argument("--path-prefix", action=_StoreOnceAction, default="/")
    chaos.add_argument("--method", action=_StoreOnceAction, default="POST")
    chaos.add_argument("--count", type=_parse_u32, action=_StoreOnceAction, default=1)
    chaos.add_argument("--seed", type=_parse_u64, action=_StoreOnceAction, default=0)
    chaos.add_argument("--epoch-ms", type=_parse_i64, action=_StoreOnceAction, default=0)
    chaos.add_argument("--cmd", action="append", required=True)

    diff = _add("diff")
    diff.add_argument("world_a")
    diff.add_argument("world_b")

    verify = _add("verify")
    verify.add_argument("--spec", action=_StoreOnceAction, required=True)
    verify.add_argument("--spec-sha256", action=_StoreOnceAction, default=None)
    verify.add_argument("--world", action=_StoreOnceAction, required=True)
    verify.add_argument("--before", action=_StoreOnceAction, default=None)

    equiv = _add("equiv")
    equiv.add_argument("--from", dest="from_world", action=_StoreOnceAction, required=True)
    equiv.add_argument("--old", action="append", required=True)
    equiv.add_argument("--new", action="append", required=True)
    equiv.add_argument("--spec", action=_StoreOnceAction, default=None)
    equiv.add_argument("--spec-sha256", action=_StoreOnceAction, default=None)
    equiv.add_argument("--seed", type=_parse_u64, action=_StoreOnceAction, default=0)

    shrink = _add("shrink")
    shrink.add_argument("--trace", action=_StoreOnceAction, required=True)
    shrink.add_argument("--cmd", action="append", required=True)
    shrink.add_argument("--retries", type=_parse_u32, action=_StoreOnceAction, default=1)

    bisect = _add("bisect")
    bisect.add_argument("--history", action=_StoreOnceAction, required=True)
    bisect.add_argument("--spec", action=_StoreOnceAction, required=True)
    bisect.add_argument("--spec-sha256", action=_StoreOnceAction, default=None)

    init_spec = _add("init-spec")
    init_spec.add_argument("file", nargs="?", default="example.simspec")

    play = _add("play")
    play.add_argument("recording")
    play.add_argument("step", choices=("still", "tilt", "walk"))
    play.add_argument("--device", action=_StoreOnceAction, default=None)

    _add("mcp")
    driver = _add("driver").add_subparsers(dest="operation", required=True)

    def _driver(name: str) -> argparse.ArgumentParser:
        return driver.add_parser(name, parents=[json_parent], allow_abbrev=False)

    _driver("probe")
    backends = ("android", "linux-x86sim", "mac-native")
    route = _driver("route")
    route.add_argument("step")
    route.add_argument("--backend", choices=backends)
    route.add_argument("--policy")
    _driver("devices").add_argument("backend", choices=backends)
    for operation in ("capture", "restore", "teardown", "reconcile"):
        command = _driver(operation)
        command.add_argument("--identity", required=True)
        if operation != "reconcile":
            command.add_argument("--policy")
        if operation in {"capture", "restore"}:
            command.add_argument("--bundle-id", required=True)
        if operation == "capture":
            command.add_argument("--epoch-ms", type=_parse_i64)
            command.add_argument("--device-snapshot-tag")
        if operation == "restore":
            command.add_argument("--snapshot-digest", required=True)
            command.add_argument("--strict-permissions", action="store_true")

    help_cmd = sub.add_parser("help", allow_abbrev=False)
    help_cmd.add_argument("topic", nargs="?", choices=sorted(NATIVE_HELP_TOPICS))

    return root


def _reject_unquoted_hyphen_values(
    expanded: Sequence[str], parser: argparse.ArgumentParser
) -> None:
    """Mirror Clap rejecting separate hyphen-prefixed option values (e.g. --epoch-ms -1)."""
    scalar_opts = {
        "--epoch-ms",
        "--label",
        "--upstream",
        "--fault",
        "--path-prefix",
        "--method",
        "--count",
        "--seed",
        "--spec",
        "--spec-sha256",
        "--world",
        "--before",
        "--from",
        "--trace",
        "--retries",
        "--history",
        "--device",
    }
    for idx, tok in enumerate(expanded):
        if tok in scalar_opts and idx + 1 < len(expanded) and expanded[idx + 1].startswith("-"):
            parser.error(f"unexpected argument {expanded[idx + 1]!r} after {tok}")


def parse_simbox_argv(
    argv: Sequence[str],
    *,
    python_parser: argparse.ArgumentParser | None = None,
    native_parser: argparse.ArgumentParser | None = None,
) -> argparse.Namespace:
    """Parse ``simbox`` argv using the exact Rust-vs-Python dispatch rule."""
    if is_native_simbox_argv(argv):
        parser = build_native_parser() if native_parser is None else native_parser
        expanded = _expand_native_argv(argv)
        _reject_unquoted_hyphen_values(expanded, parser)
        parsed = parser.parse_args(expanded)
        if not hasattr(parsed, "json"):
            parsed.json = False
        if parsed.command == "equiv" and parsed.spec is None and parsed.spec_sha256 is not None:
            parser.error("--spec-sha256 requires --spec")
        if parsed.command == "shrink" and not (1 <= parsed.retries <= 10):
            parser.error("--retries must be between 1 and 10")
        if parsed.command == "chaos" and parsed.count < 1:
            parser.error("--count must be >= 1")
        return parsed
    parser = build_parser() if python_parser is None else python_parser
    return parser.parse_args(list(argv))

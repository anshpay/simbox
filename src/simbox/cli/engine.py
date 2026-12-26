"""CLI registration and handler for ``simbox engine``."""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING, Any

from simbox.cli.common import emit_model, emit_result, resolve_attr
from simbox.cli.table import register_table
from simbox.errors import SimboxError

if TYPE_CHECKING:
    from simbox.config import SimboxConfig
    from simbox.paths import SimboxPaths


_ENGINE_TABLE = """
engine >engine_cmd | $top
engine status +json | Show installed engine status.
  --backend={reims|x86sim|all}=reims | Which engine backend to inspect (default: reims).
engine install +json apple_notice! | Install or update an engine backend.
  --backend={reims|x86sim}=reims | Engine backend to install: reims (macOS VMs) or x86sim
    | (native iOS 27.2).
  --tag | Specific GitHub release tag.
  --from-source! | Shallow-clone steelbrain/reims-vgpu and run scripts/install-ctl.sh --yes.
  --ref | Git branch/tag/SHA to build when using --from-source (default: master).
  --disable-spice! | Patch scripts/install-ctl.sh to disable SPICE server
    | (for Arch/OpenSSL-3 hosts).
  --native! | Build QEMU and reims-ctl with host-native CPU targeting (-march=native /
    | -C target-cpu=native; requires --from-source).
  --no-optimize-tcg! | Disable automatic TCG/QEMU source build optimizations
    | (--disable-qom-cast-debug, liburing, 2 GiB TB cache; requires --from-source).
  --force! | Reinstall even if the target release is already present.
  --prerelease! | Allow pre-release GitHub builds when installing prebuilt engine.
engine check-libs +json | Run ldd on discovered engine binaries to check shared libraries.
"""


def register_engine_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    register_table(subparsers, _ENGINE_TABLE, parents={"json": json_parent})


def _observed_release_ref(status: Any) -> str | None:
    """Return the first non-blank string release tag or version recorded on a status object."""
    for attr in ("tag", "version"):
        val = getattr(status, attr, None)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _check_reims_status_compat(status: Any) -> None:
    """Emit release-tag drift warning only for prebuilt release installs (not --from-source)."""
    if getattr(status, "source", None) == "source":
        return
    from simbox.compat import check_upstream_compatibility

    check_upstream_compatibility("reims-vgpu", _observed_release_ref(status))


def _set_flags(args: argparse.Namespace, specs: tuple[tuple[str, str, bool], ...]) -> list[str]:
    return [
        flag
        for flag, attr, is_opt in specs
        if (getattr(args, attr) is not None if is_opt else bool(getattr(args, attr)))
    ]


_SRC_ONLY_SPECS: tuple[tuple[str, str, bool], ...] = (
    ("--ref", "ref", True),
    ("--disable-spice", "disable_spice", False),
    ("--native", "native", False),
    ("--no-optimize-tcg", "no_optimize_tcg", False),
)


def handle_engine_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    from simbox.cli import formatting
    from simbox.compat import check_upstream_compatibility
    from simbox.config import resolve_option

    cmd = args.engine_cmd

    if cmd == "status":
        if args.backend == "x86sim":
            x_status = resolve_attr("get_x86sim_status")(paths)
            check_upstream_compatibility("x86sim", _observed_release_ref(x_status))
            return emit_model(args.json, x_status, formatting.format_x86sim_install_status, ok=None)
        reims_status = resolve_attr("get_engine_status")(paths)
        if args.backend == "all":
            x_status = resolve_attr("get_x86sim_status")(paths)
            _check_reims_status_compat(reims_status)
            check_upstream_compatibility("x86sim", _observed_release_ref(x_status))
            emit_result(
                args.json,
                lambda: {"reims": reims_status.to_dict(), "x86sim": x_status.to_dict()},
                lambda: (
                    f"{formatting.format_engine_status(reims_status)}\n\n"
                    f"{formatting.format_x86sim_install_status(x_status)}"
                ),
            )
            return 0
        _check_reims_status_compat(reims_status)
        return emit_model(args.json, reims_status, formatting.format_engine_status, ok=None)

    if cmd == "install":
        if args.backend == "x86sim":
            bad = _set_flags(args, (("--from-source", "from_source", False), *_SRC_ONLY_SPECS))
            if bad:
                raise SimboxError(
                    f"{', '.join(bad)} cannot be used with --backend x86sim",
                    hint="Use 'simbox engine install --backend x86sim [--tag TAG] [--force]'.",
                )
            tag = resolve_option(
                args.tag,
                env_var="SIMBOX_X86SIM_TAG",
                config_value=config.x86sim_tag if config is not None else None,
                default=None,
            )
            x_status = resolve_attr("install_x86sim")(
                paths, tag=tag, force=args.force, include_prerelease=args.prerelease
            )
            check_upstream_compatibility("x86sim", _observed_release_ref(x_status))
            return emit_model(args.json, x_status, formatting.format_x86sim_install_status, ok=None)

        if args.from_source:
            bad = _set_flags(
                args,
                (
                    ("--tag", "tag", True),
                    ("--force", "force", False),
                    ("--prerelease", "prerelease", False),
                ),
            )
            if bad:
                raise SimboxError(
                    f"Cannot combine {', '.join(bad)} with --from-source",
                    hint=(
                        "Use --ref <BRANCH|TAG|SHA> with --from-source, or omit "
                        "--from-source for prebuilt releases."
                    ),
                )
            src_kw: dict[str, Any] = {"ref": "master" if args.ref is None else args.ref}
            if args.disable_spice:
                src_kw["disable_spice"] = True
            if args.native:
                src_kw["native_cpu"] = True
            if args.no_optimize_tcg:
                src_kw["optimize_tcg"] = False
            status = resolve_attr("install_engine_from_source")(paths, **src_kw)
        else:
            bad = _set_flags(args, _SRC_ONLY_SPECS)
            if bad:
                raise SimboxError(
                    f"{', '.join(bad)} can only be used with --from-source",
                    hint=(
                        "Pass --from-source with --ref / --disable-spice / --native / "
                        "--no-optimize-tcg, or use --tag <TAG> for a prebuilt release."
                    ),
                )
            tag = resolve_option(
                args.tag,
                env_var="SIMBOX_REIMS_TAG",
                config_value=config.reims_tag if config is not None else None,
                default=None,
            )
            status = resolve_attr("install_prebuilt_engine")(
                paths, tag=tag, force=args.force, include_prerelease=args.prerelease
            )
            _check_reims_status_compat(status)
        return emit_model(args.json, status, formatting.format_engine_status, ok=None)

    if cmd == "check-libs":
        results = resolve_attr("check_engine_libs")(paths)
        overall_ok = (
            any(r.binary_name == "reims-ctl" and r.present for r in results)
            and any(r.binary_name.startswith("qemu-system-") and r.present for r in results)
            and all(r.ok for r in results if r.present)
        )
        emit_result(
            args.json,
            lambda: {"ok": overall_ok, "results": [r.to_dict() for r in results]},
            lambda: formatting.format_lib_checks(results),
        )
        return 0 if overall_ok else 1

    raise SimboxError(f"Unhandled engine subcommand: {cmd!r}")

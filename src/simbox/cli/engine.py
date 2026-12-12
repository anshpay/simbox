"""CLI registration and handler for ``simbox engine``."""

from __future__ import annotations

import argparse
from typing import TYPE_CHECKING, Any

from simbox.cli.common import print_json, resolve_attr
from simbox.cli.formatting import (
    format_engine_status,
    format_lib_checks,
    format_x86sim_install_status,
)
from simbox.compat import check_upstream_compatibility
from simbox.errors import SimboxError
from simbox.paths import SimboxPaths

if TYPE_CHECKING:
    from simbox.config import SimboxConfig


def register_engine_parsers(
    subparsers: argparse._SubParsersAction[Any],
    json_parent: argparse.ArgumentParser,
) -> None:
    engine_parser = subparsers.add_parser(
        "engine",
        help="Manage reims-vgpu (macOS VM) and x86sim (Linux-native iOS 27.2) engines.",
    )
    engine_sub = engine_parser.add_subparsers(dest="engine_cmd", required=True)

    engine_status = engine_sub.add_parser(
        "status", parents=[json_parent], help="Show installed engine status."
    )
    engine_status.add_argument(
        "--backend",
        choices=("reims", "x86sim", "all"),
        default="reims",
        help="Which engine backend to inspect (default: reims).",
    )

    engine_install = engine_sub.add_parser(
        "install", parents=[json_parent], help="Install or update an engine backend."
    )
    engine_install.set_defaults(apple_notice=True)
    engine_install.add_argument(
        "--backend",
        choices=("reims", "x86sim"),
        default="reims",
        help="Engine backend to install: reims (macOS VMs) or x86sim (native iOS 27.2).",
    )
    engine_install.add_argument("--tag", default=None, help="Specific GitHub release tag.")
    engine_install.add_argument(
        "--from-source",
        action="store_true",
        help="Shallow-clone steelbrain/reims-vgpu and run scripts/install-ctl.sh --yes.",
    )
    engine_install.add_argument(
        "--ref",
        default=None,
        help="Git branch/tag/SHA to build when using --from-source (default: master).",
    )
    engine_install.add_argument(
        "--disable-spice",
        action="store_true",
        help="Patch scripts/install-ctl.sh to disable SPICE server (for Arch/OpenSSL-3 hosts).",
    )
    engine_install.add_argument(
        "--native",
        action="store_true",
        help=(
            "Build QEMU and reims-ctl with host-native CPU targeting (-march=native / "
            "-C target-cpu=native; requires --from-source)."
        ),
    )
    engine_install.add_argument(
        "--no-optimize-tcg",
        action="store_true",
        help=(
            "Disable automatic TCG/QEMU source build optimizations "
            "(--disable-qom-cast-debug, liburing, 2 GiB TB cache; requires --from-source)."
        ),
    )
    engine_install.add_argument(
        "--force",
        action="store_true",
        help="Reinstall even if the target release is already present.",
    )
    engine_install.add_argument(
        "--prerelease",
        action="store_true",
        help="Allow pre-release GitHub builds when installing prebuilt engine.",
    )

    engine_sub.add_parser(
        "check-libs",
        parents=[json_parent],
        help="Run ldd on discovered engine binaries to check shared libraries.",
    )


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
    check_upstream_compatibility("reims-vgpu", _observed_release_ref(status))


def handle_engine_command(
    paths: SimboxPaths,
    args: argparse.Namespace,
    *,
    config: SimboxConfig | None = None,
) -> int:
    from simbox.config import resolve_option

    if args.engine_cmd == "status":
        if args.backend == "x86sim":
            x_status = resolve_attr("get_x86sim_status")(paths)
            check_upstream_compatibility("x86sim", _observed_release_ref(x_status))
            if args.json:
                print_json(x_status.to_dict())
            else:
                print(format_x86sim_install_status(x_status))
            return 0
        if args.backend == "all":
            reims_status = resolve_attr("get_engine_status")(paths)
            x_status = resolve_attr("get_x86sim_status")(paths)
            _check_reims_status_compat(reims_status)
            check_upstream_compatibility("x86sim", _observed_release_ref(x_status))
            if args.json:
                print_json(
                    {
                        "reims": reims_status.to_dict(),
                        "x86sim": x_status.to_dict(),
                    }
                )
            else:
                print(format_engine_status(reims_status))
                print("")
                print(format_x86sim_install_status(x_status))
            return 0
        status = resolve_attr("get_engine_status")(paths)
        _check_reims_status_compat(status)
        if args.json:
            print_json(status.to_dict())
        else:
            print(format_engine_status(status))
        return 0

    if args.engine_cmd == "install":
        if args.backend == "x86sim":
            unsupported_flags: list[str] = []
            if args.from_source:
                unsupported_flags.append("--from-source")
            if args.ref is not None:
                unsupported_flags.append("--ref")
            if args.disable_spice:
                unsupported_flags.append("--disable-spice")
            if args.native:
                unsupported_flags.append("--native")
            if args.no_optimize_tcg:
                unsupported_flags.append("--no-optimize-tcg")
            if unsupported_flags:
                raise SimboxError(
                    f"{', '.join(unsupported_flags)} cannot be used with --backend x86sim",
                    hint="Use 'simbox engine install --backend x86sim [--tag TAG] [--force]'.",
                )
            effective_tag = resolve_option(
                args.tag,
                env_var="SIMBOX_X86SIM_TAG",
                config_value=config.x86sim_tag if config is not None else None,
                default=None,
            )
            x_status = resolve_attr("install_x86sim")(
                paths,
                tag=effective_tag,
                force=args.force,
                include_prerelease=args.prerelease,
            )
            check_upstream_compatibility("x86sim", _observed_release_ref(x_status))
            if args.json:
                print_json(x_status.to_dict())
            else:
                print(format_x86sim_install_status(x_status))
            return 0

        if args.from_source:
            conflicts: list[str] = []
            if args.tag is not None:
                conflicts.append("--tag")
            if args.force:
                conflicts.append("--force")
            if args.prerelease:
                conflicts.append("--prerelease")
            if conflicts:
                raise SimboxError(
                    f"Cannot combine {', '.join(conflicts)} with --from-source",
                    hint=(
                        "Use --ref <BRANCH|TAG|SHA> with --from-source, or omit "
                        "--from-source for prebuilt releases."
                    ),
                )
            src_kwargs: dict[str, Any] = {"ref": "master" if args.ref is None else args.ref}
            if args.disable_spice:
                src_kwargs["disable_spice"] = True
            if args.native:
                src_kwargs["native_cpu"] = True
            if args.no_optimize_tcg:
                src_kwargs["optimize_tcg"] = False
            status = resolve_attr("install_engine_from_source")(paths, **src_kwargs)
        else:
            src_only: list[str] = []
            if args.ref is not None:
                src_only.append("--ref")
            if args.disable_spice:
                src_only.append("--disable-spice")
            if args.native:
                src_only.append("--native")
            if args.no_optimize_tcg:
                src_only.append("--no-optimize-tcg")
            if src_only:
                raise SimboxError(
                    f"{', '.join(src_only)} can only be used with --from-source",
                    hint=(
                        "Pass --from-source with --ref / --disable-spice / --native / "
                        "--no-optimize-tcg, or use --tag <TAG> for a prebuilt release."
                    ),
                )
            effective_reims_tag = resolve_option(
                args.tag,
                env_var="SIMBOX_REIMS_TAG",
                config_value=config.reims_tag if config is not None else None,
                default=None,
            )
            status = resolve_attr("install_prebuilt_engine")(
                paths,
                tag=effective_reims_tag,
                force=args.force,
                include_prerelease=args.prerelease,
            )
            _check_reims_status_compat(status)
        if args.json:
            print_json(status.to_dict())
        else:
            print(format_engine_status(status))
        return 0

    if args.engine_cmd == "check-libs":
        results = resolve_attr("check_engine_libs")(paths)
        reims_present = any(r.binary_name == "reims-ctl" and r.present for r in results)
        qemu_present = any(r.binary_name.startswith("qemu-system-") and r.present for r in results)
        all_present_ok = all(r.ok for r in results if r.present)
        overall_ok = reims_present and qemu_present and all_present_ok
        if args.json:
            print_json(
                {
                    "ok": overall_ok,
                    "results": [r.to_dict() for r in results],
                }
            )
        else:
            print(format_lib_checks(results))
        return 0 if overall_ok else 1

    raise SimboxError(f"Unhandled engine subcommand: {args.engine_cmd!r}")

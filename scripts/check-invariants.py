"""Check repository invariants in tracked and new, non-ignored sources."""

from __future__ import annotations

import ast
import builtins
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tokenize
from collections import ChainMap, Counter
from collections.abc import Callable, Generator, Iterable, Iterator, Sequence
from itertools import chain
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# One fingerprint per legacy occurrence. Delete the reported stale ID when fixing it.
# Nothing but tests, or code outside this repository, can use an unused-definition entry.
# Android driver test 0f95eb1cd2 polls for the grandchild lock and PID file via real_sleep.
LEGACY = """
crates/simbox-cli/src/lib.rs suppression c85e15acbf
crates/simbox-cli/tests/mcp.rs sleep 62c481cd71 a538ddfda7 be28457b76
crates/simbox-kernel/src/lib.rs suppression fbfa486fa3
crates/simbox-kernel/tests/stateful.rs suppression 15e08b4aef
crates/simbox-verify/src/runner.rs sleep 7311f97a08
crates/simbox-world/src/drivers/android.rs sleep f04b8e25e8
crates/simbox-world/src/drivers/android.rs suppression acc8eedb6d acc8eedb6d
crates/simbox-world/src/drivers/android/quick_boot_tests.rs sleep d9fb70093b
crates/simbox-world/src/drivers/x86sim.rs suppression 4298db5f2a
crates/simbox-world/src/multi.rs sleep 8db47006cd
crates/simbox-world/src/world/gates.rs sleep df6ece1136 aaaa63e86f
crates/simbox-world/tests/common/android_quick_boot.rs sleep 1692a5f49e
crates/simbox-world/tests/driver_x86sim.rs sleep ca927b3443 35973efb68 b5a6c806a4 f9e2cce71e
crates/simbox-world/tests/driver_x86sim.rs sleep ef200115a8 5f089e5aa8 2a6376495d a7a5b794d7
crates/simbox-world/tests/drivers_core.rs sleep 8bddf5bf75 401620c440
crates/simbox-world/tests/multi_participant.rs sleep a279f8fecd 935c41bce8 8a6e07ad8f 069c1fbd62
crates/simbox-world/tests/qemu_rr.rs sleep 2161ae629b d513220f8c d513220f8c d513220f8c
src/simbox/_png.py suppression da3e3584bc
src/simbox/_png.py unused-definition validate_png_file
src/simbox/cli/iphone.py missing-timeout de681c3c3f
src/simbox/config.py suppression ade8871bf2
src/simbox/deploy/onboarding.py suppression 193d9cf143
src/simbox/deploy/onboarding.py unused-definition refresh_capabilities
src/simbox/engine/prebuilt.py unused-definition select_linux_x86_64_release
src/simbox/engine/source_build.py suppression a133d698ef
src/simbox/engine/source_build.py unused-definition _source_install_lock
src/simbox/fabric/artifacts.py unused-definition inspect_app_bundle_id
src/simbox/fabric/darwin_host.py unused-definition probe_darwin_memory_gb
src/simbox/fabric/drivers/android.py unused-definition _scan_system_images
src/simbox/fabric/drivers/linux_x86sim.py suppression 0448dbc10c 2520f1f136
src/simbox/fabric/drivers/mac_tart_vm.py unused-definition _tart_store_key _vm_staging_dir
src/simbox/fabric/drivers/mac_tart_vm.py unused-definition _read_tart_vm_instance_identity
src/simbox/fabric/drivers/mac_tart_vm.py unused-definition _terminate_verified_child_pid
src/simbox/fabric/drivers/physical_ios.py unused-definition parse_devicectl_devices_json
src/simbox/fabric/interop.py unused-definition is_simlock_cooling_barrier_held _read_lease_file
src/simbox/fabric/protocol.py unused-definition extract_verified_boot_uuid reconcile_boot_ownership
src/simbox/fabric/protocol.py unused-definition PairingCapableDriver all_drivers
src/simbox/fabric/protocol.py unused-definition driver_boot_declares_expected_uuid
src/simbox/fabric/protocol.py unused-definition driver_boot_declares_expected_device_path
src/simbox/fabric/router.py unused-definition route_step
src/simbox/fabric/sharding.py unused-definition reattach_request
src/simbox/fabric/simtrace.py unused-definition inspect_simtrace
src/simbox/fabric/sweep.py suppression 62a8591232
src/simbox/fabric/verify.py suppression dbc606ae91
src/simbox/fabric/visual_diff.py unused-definition compare_png_files
src/simbox/fabric/warm_pool_index.py unused-definition inspect_x86sim_freeze_file
src/simbox/fabric/warm_pool_models.py unused-definition get_slot_by_id
src/simbox/fabric/warm_pool_persistence.py unused-definition warm_pool_state_path
src/simbox/fabric/warm_pool_persistence.py unused-definition warm_pool_lock_path
src/simbox/iphone.py unused-definition _pack_app_bundle_tar
src/simbox/logging_setup.py suppression 9f8b3c7708
src/simbox/native/client.py missing-timeout 60693a6c70
src/simbox/native/client.py suppression 1ac2e002d6
src/simbox/native/models.py missing-timeout 22966b5a2a
src/simbox/native/models.py unused-definition read_x86sim_device_udid_from_path
src/simbox/native/parsers.py unused-definition probe_x86sim_gpus probe_x86sim_runtimes
src/simbox/qmp.py unused-definition system_powerdown send_text click_at AutoPauseController
src/simbox/smoke.py suppression e8c7b5ff9f
src/simbox/smoke.py unused-definition _paeth_predictor
src/simbox/ssh/client.py unused-definition close_master copy_to_guest copy_from_guest
src/simbox/turbo/pool.py suppression 0774d94295
src/simbox/turbo/pool.py unused-definition freeze_lock
src/simbox/vm.py unused-definition set_extra_args
tests/test_benchmark.py suppression 053934e145 a693fc2bdd d753c3f183
tests/test_cli.py suppression 19051f575b
tests/test_cli_hardening_track6.py suppression b4482a4653 d3ad14399d
tests/test_core.py sleep cbc35c6cab
tests/test_core.py suppression 888e1406ed 9f78e0b840 d2cbfc83f7 0aec295307
tests/test_deploy.py sleep 1b42a74ec8 d449f596ba
tests/test_deploy_mesh.py sleep b8d5bc8d28 834616e149
tests/test_deploy_mesh.py suppression a9e75e37c0
tests/test_deploy_mesh_server.py sleep 2f67ed2717
tests/test_deploy_mesh_worker.py sleep 80c1fa8663
tests/test_deploy_mesh_worker.py suppression 6433d9dcd1
tests/test_doctor.py suppression a7b81a0289
tests/test_engine_source_build.py suppression c1daa2c481 e63ddd636b 7647fa4e29 2a71f4547f 1bc966da69
tests/test_engine_source_build.py suppression 59b24c3ada
tests/test_fabric_cas_transfer.py suppression d0fcfb9258 a70d40e059 101d42e423 a004aea32b f8ae7a12b0
tests/test_fabric_driver_android.py sleep 0f95eb1cd2 3ba808dc4d 644c85cf3e 9ba16f42e3
tests/test_fabric_driver_android.py suppression d9a430297e db36635a81 d73d6ed23a 615b682bec
tests/test_fabric_driver_android.py suppression cf574ff702 a126c1fb3e 6e049ec570 86abeceb7c
tests/test_fabric_driver_contracts.py suppression 7d9a8c93f4 7d9a8c93f4 b2d76ddd19 8c5aec018f
tests/test_fabric_driver_contracts.py suppression 86481125e5 86481125e5 8f9a3e791a 8f9a3e791a
tests/test_fabric_driver_contracts.py suppression 8f9a3e791a 8f9a3e791a 8f9a3e791a
tests/test_fabric_driver_physical_ios.py suppression 18d3a63ed6 6c1b053352 c22032e5a9
tests/test_fabric_driver_tart.py sleep 7df44ad5a8 cbc132dad6 db2dd273ed
tests/test_fabric_driver_tart.py suppression 42edabdb6a b91649497d 5d468b7c81 5024f66f02 47156b3444
tests/test_fabric_driver_tart.py suppression 7dca02d8ef
tests/test_fabric_drivers_linux.py suppression 7c171a7401 73b4fad92f cd013657a9 81180c9fb5
tests/test_fabric_drivers_linux.py suppression 89b31c8f38 cdf7699369 689d2f32a6 fff5976558
tests/test_fabric_drivers_linux.py suppression a2c5f463ee 82ada4611b 52bafa708a 52bafa708a
tests/test_fabric_drivers_linux.py suppression b9056163b4 a1a6cf3df4 7655999dc7 baa934fc96
tests/test_fabric_drivers_linux.py suppression b3af07edd6 048ea4783c 4abd1cd4b1 f7a59c1dc2
tests/test_fabric_drivers_linux.py suppression 16c356bcfe 6cbc9dc6fe
tests/test_fabric_hardening_track4.py suppression a079ee9c5a 0f881c59eb 8479a17b6f 25e12f7718
tests/test_fabric_mesh_protocol.py suppression 5e8e63eb77 adf9975825 b6fbc84316 7cdd0a7815
tests/test_fabric_models.py sleep 2b3e53fa4f
tests/test_fabric_models.py suppression ece3a4fca5 893c0cb0db 5a26d9c4f6 a99184f35a 126d0debc7
tests/test_fabric_models.py suppression f66095bfe0 f004a940b9
tests/test_fabric_remote_mesh.py suppression 2ef42bdf14 268dc9ee28
tests/test_fabric_router.py suppression da5fd80c73 bf5ffee47d ed08da271f bd82d5ee97
tests/test_fabric_runner_and_verify.py sleep 950ffc9e6d
tests/test_fabric_runner_and_verify.py suppression ec48632866 56524ef1aa
tests/test_fabric_simstate.py suppression 6cca11a6b5 e508d9dba7 d2d8dc7781 e508d9dba7 6cca11a6b5
tests/test_fabric_simstate.py suppression e508d9dba7
tests/test_fabric_simtrace.py suppression ced7bb48de 4b1ccc6e6a 74a3d8de79 4b70f231a9 3c83fe2f78
tests/test_fabric_sweep.py sleep 7948e9304d
tests/test_fabric_sweep.py suppression 3fc881122b d33f08e776 95a7b3a5b6 136774950a 277b25892e
tests/test_fabric_sweep.py suppression 573e20c293 a3203b039e c932612501 8c1fdd8ce7 72914ab206
tests/test_fabric_sweep.py suppression a3203b039e a3203b039e e160d5d2f0 03d13322eb facdd4b208
tests/test_fabric_sweep.py suppression a3203b039e 09d16e750b d0a06819bc a3203b039e dc5da4f7d7
tests/test_fabric_sweep.py suppression b61e2eb1f8 eb49fda156 766e82842b b09108afad
tests/test_fabric_topology.py suppression 63357c927d b7b2eff653 e2e760e15e 5606e5b784 111f9c673a
tests/test_fabric_topology.py suppression 111f9c673a d8cfd176a6
tests/test_fabric_visual_diff.py suppression 5f4dc8d3a3 5f4dc8d3a3 4ea34583be 628cead82e
tests/test_fabric_warm_pool.py sleep 6bbc3abc7e 05dbfaa5fc f5a8130b3e f38c13b266
tests/test_fabric_warm_pool.py suppression 8230eec8ae baa934fc96 65449e7aa4 baa934fc96 65449e7aa4
tests/test_fabric_warm_pool.py suppression e22afb8104 e88cf9af19
tests/test_guest_scripts.py sleep 064a2e3f55 064a2e3f55 90bfb052d8 c99e15d91e
tests/test_iphone_bridge.py sleep dc75043dd4 21ec619cd4 83404bcfa3 cbf0b64ca2 fe9421dcd8 fe9421dcd8
tests/test_iphone_bridge.py sleep fe9421dcd8 b045dd41cf
tests/test_iphone_bridge.py suppression 05e9a301f9 21b6a19338 0538670feb cf56e16d28 9ce058d8bb
tests/test_iphone_bridge.py suppression f3cfa94951 7e597e0d0c e13c643f55 b8cecf4755 9380f63008
tests/test_iphone_bridge.py suppression 5dc8110e40 00bb2715be 96522218d7 3728d68bea aa5e0b2a21
tests/test_iphone_bridge.py suppression 8078974138 775d835448 0ee5da9779 1924cf80c5 3d6f16f95b
tests/test_iphone_bridge.py suppression fbd6ab3f8b ebeb6cc08a fc04d91247 4e7f0f1a46 1c88a7ca16
tests/test_iphone_bridge.py suppression 7700d6e85d 7a02133977 1c0cbde42f bbcd3bcf5f cb2079c562
tests/test_iphone_bridge.py suppression 36e5e40524 2bd8aa9ca0 f5d9ee9c0d 7e71c43142 86eff8ac2a
tests/test_iphone_bridge.py suppression 794bc76d4c 772a3c6ac6
tests/test_macos27.py suppression 70afeb6e7b 5e64455ab0 b3692e4aec
tests/test_mesh_cas_and_remote_exec.py sleep 83cf3b2c89 704d61a692
tests/test_mesh_cas_and_remote_exec.py suppression c4d1c49428 8ce3543109
tests/test_mesh_delivery_recovery.py sleep 10c1326157 0213aa85df 543eb6d27f b5b4b3a180 8d88164ee5
tests/test_mesh_delivery_recovery.py sleep eea4361e2e a4e4fdd461 d21c376e27 e327db26ba
tests/test_mesh_delivery_recovery.py suppression 6bd86a9eed
tests/test_optimize.py suppression da89616e20 7d04e26146 7abd78e1de 6b1683972b e93940a6dd e93940a6dd
tests/test_paths.py suppression 7971e6ed23
tests/test_physical_ios_pipeline.py suppression 5bb942ebff
tests/test_profiles.py suppression 83743f7aa6
tests/test_qmp.py sleep f32a7cf3f4 9d5f073967
tests/test_qmp.py suppression 3468280763 32254cc0ba 89cc683180 32ce0d94d8 5a62817173
tests/test_quickstart.py suppression 998d3b59a4 1584c2a45d 36ae8b7973 89c1ecd924
tests/test_remote_worker.py suppression f3cdd3e85c 8772900cb3 a74688bad8 714c792b2a
tests/test_smoke.py suppression 30fcfd02b4 efae795672 e08c482771 7fc71779f0
tests/test_ssh.py sleep 3cff0403d5 9243f05dae 9243f05dae
tests/test_ssh.py suppression b47a7b536a b9df724e89 d1556ea18a 7b38c59b8f 1f4a232cde 0d9f8903a4
tests/test_ssh.py suppression 1b7df0608a 3b78e6b7be 1bfacde1c2 681e534014 681e534014 37da4bacde
tests/test_turbo.py suppression bea58f3995 36be7fc2b2 baa934fc96 baa934fc96 65449e7aa4 63b6c7c4ca
tests/test_turbo.py suppression 65449e7aa4 baa934fc96 2bc7b1568e baa934fc96 65449e7aa4 b0a10ad46c
tests/test_turbo.py suppression 65449e7aa4 efed6945ee 514f5f7615 ed7ebf3a4e
tests/test_vm.py suppression 66fcecda78 d35201c735 f33c2e1ad5
tests/test_x86sim.py suppression d862bb4389 3e7ca27ebb 5abd5a3624 97be79c58f c461d72a6c 1c6229a43f
tests/test_x86sim.py suppression 249ffa6f79 c6aca31b87 751dbeef99 7657fb1b0c d142b71113 b8d9ca6af8
tests/test_x86sim.py suppression f2b73c5f53 956d9a0ee1 e9ffa7f580 d074c40c7a 607f08fef7 c3f4cfa857
tests/test_x86sim.py suppression d2bb564a82 3ca8aab955 f745f9ba09 e517d9b1f1
"""

SUPPRESSION = re.compile(
    r"#\s*(?:ruff:\s*|flake8:\s*)?noqa\b(?:\s*:\s*[A-Z]+\d+(?:[,\s]+[A-Z]+\d+)*)?"
    r"|#\s*type:\s*ignore\b(?:\[[^\]]*\])?",
    re.I,
)


DEFINITIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
# Any other decorator may register the definition, so something can call it without naming it.
PLAIN_DECORATORS = {
    *("cache", "cached_property", "classmethod", "contextmanager", "dataclass", "lru_cache"),
    *("overload", "property", "runtime_checkable", "setter", "staticmethod"),
}

type Bindings = dict[str, set[str]]
type Exit = tuple[ast.Return | ast.Raise | ast.Break | ast.Continue, Bindings]
type Walk = Generator[tuple[ast.Call, set[str]], None, bool]


def merge(states: list[Bindings]) -> Bindings:
    return {
        name: set().union(*(state.get(name, {name}) for state in states))
        for name in set().union(*states)
    }


def join_paths(bindings: Bindings, outcomes: list[Bindings]) -> bool:
    # Restore in place so deferred function bodies see the merged bindings.
    if outcomes:
        merged = merge(outcomes)
        bindings.clear()
        bindings.update(merged)
    return not outcomes


def loop_exits(exits: list[Exit], start: int, normal: list[Bindings]) -> list[Bindings]:
    after = []
    pending = exits[start:]
    del exits[start:]
    for end, state in pending:
        if isinstance(end, ast.Break):
            after.append(state)
        elif isinstance(end, ast.Continue):
            normal.append(state)
        else:
            exits.append((end, state))
    return after


def walk_loop(
    node: ast.For | ast.AsyncFor | ast.While,
    bindings: Bindings,
    exits: list[Exit],
    block: Callable[[Iterable[ast.AST], Bindings], Walk],
) -> Walk:
    if not isinstance(node, ast.While):
        yield from block([node.iter], bindings)
    after = []
    for _ in range(2):
        header = bindings.copy()
        if isinstance(node, ast.While):
            yield from block([node.test], bindings)
        normal = [bindings.copy()]
        if not isinstance(node, ast.While):
            yield from block([node.target], bindings)
        start = len(exits)
        if not (yield from block(node.body, bindings)):
            normal.append(bindings.copy())
        after.extend(loop_exits(exits, start, normal))
        join_paths(bindings, normal)
        if bindings == header:
            break
    if not (yield from block(node.orelse, bindings)):
        after.append(bindings)
    return join_paths(bindings, after)


def bind_import(node: ast.Import | ast.ImportFrom, bindings: Bindings) -> None:
    if isinstance(node, ast.Import):
        for name in node.names:
            root = name.name.split(".")[0]
            bindings[name.asname or root] = {name.name if name.asname else root}
    else:
        for name in node.names:
            bindings[name.asname or name.name] = {f"{'.' * node.level}{node.module}.{name.name}"}


def call_targets(func: ast.expr, bindings: Bindings) -> set[str]:
    if isinstance(func, ast.NamedExpr):
        return call_targets(func.value, bindings)
    if isinstance(func, ast.IfExp):
        return call_targets(func.body, bindings) | call_targets(func.orelse, bindings)
    if isinstance(func, ast.BoolOp):
        return {name for value in func.values for name in call_targets(value, bindings)}
    if isinstance(func, ast.Name):
        return bindings.get(func.id, {func.id})
    if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name):
        module = func.value.id
        return {f"{name}.{func.attr}" for name in bindings.get(module, {module})}
    return set()


def assignment_pairs(target: ast.expr, value: ast.expr) -> Iterator[tuple[ast.expr, ast.expr]]:
    if (
        isinstance(target, (ast.Tuple, ast.List))
        and isinstance(value, (ast.Tuple, ast.List))
        and len(target.elts) == len(value.elts)
        and not any(isinstance(e, ast.Starred) for e in (*target.elts, *value.elts))
    ):
        for left, right in zip(target.elts, value.elts, strict=True):
            yield from assignment_pairs(left, right)
    else:
        yield target, value


def may_raise(node: ast.AST, bindings: Bindings) -> bool:
    if isinstance(node, ast.Assign):
        return len(node.targets) != 1 or not isinstance(node.targets[0], ast.Name)
    if isinstance(node, ast.AnnAssign):
        return not isinstance(node.target, ast.Name)
    if isinstance(node, ast.Name):
        return (
            isinstance(node.ctx, ast.Load)
            and node.id not in bindings
            and node.id not in vars(builtins)
        )
    if isinstance(node, ast.expr):
        # Visit container elements, lambda defaults and assignment values individually.
        return not isinstance(
            node, (ast.Constant, ast.Lambda, ast.List, ast.Tuple, ast.Set, ast.Dict, ast.NamedExpr)
        )
    return isinstance(
        node,
        (
            ast.Assert,
            ast.Import,
            ast.ImportFrom,
            ast.AugAssign,
            ast.Delete,
            ast.For,
            ast.AsyncFor,
            ast.Match,
        ),
    )


def may_suppress(expr: ast.expr, bindings: Bindings) -> bool:
    return not (
        isinstance(expr, ast.Call)
        and call_targets(expr.func, bindings) == {"contextlib.nullcontext"}
    )


def walk_with(
    node: ast.With | ast.AsyncWith,
    bindings: Bindings,
    exits: list[Exit],
    suppressible: list[list[Bindings]],
    block: Callable[[Iterable[ast.AST], Bindings], Walk],
) -> Walk:
    start = len(exits)
    snapshots: list[Bindings] | None = None
    for item in node.items:
        # An entered manager protects its own target assignment and all later entries.
        if snapshots is not None:
            snapshots.append(bindings.copy())
            yield from block([item], bindings)
            snapshots.append(bindings.copy())
            continue
        can_suppress = may_suppress(item.context_expr, bindings)
        yield from block([item.context_expr], bindings)
        if can_suppress:
            snapshots = []
            suppressible.append(snapshots)
        if item.optional_vars:
            yield from block([item.optional_vars], bindings)
    stopped = yield from block(node.body, bindings)
    if snapshots is None:
        return stopped
    suppressible.pop()
    if not stopped:
        snapshots.append(bindings)
    snapshots.extend(state for end, state in exits[start:] if isinstance(end, ast.Raise))
    return join_paths(bindings, snapshots)


def comprehension_steps(
    node: ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp,
) -> Iterator[ast.expr]:
    for generator in node.generators:
        yield generator.iter
        yield generator.target
        yield from generator.ifs
    if isinstance(node, ast.DictComp):
        yield node.key
        yield node.value
    else:
        yield node.elt


def propagate_exceptions(
    finalbody: list[ast.stmt],
    exceptional: list[Bindings],
    managers: list[list[Bindings]],
    block: Callable[[Iterable[ast.AST], Bindings], Walk],
) -> Iterator[tuple[ast.Call, set[str]]]:
    if exceptional:
        raised = merge(exceptional)
        if not (yield from block(finalbody, raised)):
            for manager in managers:
                manager.append(raised)


def python_calls(
    scope: ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda,
    enclosing: dict[str, set[str]],
) -> Iterator[tuple[ast.Call, set[str]]]:
    aliases = enclosing.copy()
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        for arg in ast.iter_child_nodes(scope.args):
            if isinstance(arg, ast.arg):
                aliases[arg.arg] = set()

    nested = []

    exits: list[Exit] = []
    protected: list[list[Bindings]] = []
    suppressible: list[list[Bindings]] = []

    def block(path: Iterable[ast.AST], bindings: Bindings) -> Walk:
        for step in path:
            stopped = yield from visit(step, bindings)
            if protected and isinstance(step, ast.stmt):
                # The next statement can raise before it changes any bindings.
                state = bindings.copy()
                for snapshots in protected:
                    snapshots.append(state)
            if stopped:
                return True
        return False

    def branches(
        paths: Sequence[Sequence[ast.AST]], bindings: Bindings, success: Bindings | None = None
    ) -> Walk:
        before = bindings.copy()
        outcomes = [] if success is None else [success]
        for path in paths:
            bindings.clear()
            bindings.update(before)
            if not (yield from block(path, bindings)):
                outcomes.append(bindings.copy())
        return join_paths(bindings, outcomes)

    def visit(node: ast.AST, bindings: Bindings) -> Walk:
        if suppressible and may_raise(node, bindings):
            for snapshots in suppressible:
                snapshots.append(bindings.copy())
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            nested.append((node, bindings))
            for child in ast.iter_child_nodes(node):
                if not isinstance(child, ast.stmt) and child is not node.body:
                    yield from visit(child, bindings)
            if not isinstance(node, ast.Lambda):
                bindings[node.name] = set()
            return False
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            # Comprehension targets are local and the body may never run.
            return (yield from block(comprehension_steps(node), bindings.copy()))
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr)):
            if node.value is not None:
                yield from visit(node.value, bindings)
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                # Resolve all values before stores so swaps preserve the original bindings.
                assignments = [
                    (left, call_targets(right, bindings))
                    for target in targets
                    for left, right in assignment_pairs(target, node.value)
                ]
                for target, assigned in assignments:
                    if isinstance(target, ast.Name):
                        bindings[target.id] = assigned
                    else:
                        yield from visit(target, bindings)
            if isinstance(node, ast.AnnAssign):
                yield from visit(node.annotation, bindings)
            return False
        if isinstance(node, ast.BoolOp):
            outcomes = []
            for value in node.values:
                yield from visit(value, bindings)
                outcomes.append(bindings.copy())
            return join_paths(bindings, outcomes)
        if isinstance(node, ast.IfExp):
            yield from visit(node.test, bindings)
            return (yield from branches([[node.body], [node.orelse]], bindings))
        if isinstance(node, ast.If):
            yield from visit(node.test, bindings)
            return (yield from branches([node.body, node.orelse], bindings))
        if isinstance(node, (ast.Try, ast.TryStar)):
            start = len(exits)
            snapshots = [bindings.copy()]
            # An enclosing manager sees exceptions only after this finally runs.
            outer = suppressible.copy() if node.finalbody else []
            exceptional: list[Bindings] = []
            if outer:
                suppressible[:] = [exceptional]
            protected.append(snapshots)
            stopped = yield from block(node.body, bindings)
            handlers = merge(snapshots)
            if not stopped:
                stopped = yield from block(node.orelse, bindings)
            success = None if stopped else bindings.copy()
            bindings.clear()
            bindings.update(handlers)
            stopped = yield from branches([[h] for h in node.handlers], bindings, success)
            protected.pop()
            if not node.finalbody:
                return stopped
            pending = exits[start:]
            del exits[start:]
            if outer:
                suppressible[:] = outer
                yield from propagate_exceptions(node.finalbody, exceptional, outer, block)
            else:
                incoming = merge([*snapshots, *(state for _, state in pending), bindings])
                if (stopped or incoming != bindings) and (
                    yield from block(node.finalbody, incoming)
                ):
                    return True
            for end, state in pending:
                if not (yield from block(node.finalbody, state)):
                    exits.append((end, state))
            return stopped or (yield from block(node.finalbody, bindings))
        if isinstance(node, ast.Match):
            yield from visit(node.subject, bindings)
            paths: list[list[ast.AST]] = [[case] for case in node.cases]
            last = node.cases[-1]
            if last.guard or not isinstance(last.pattern, ast.MatchAs) or last.pattern.pattern:
                paths.append([])
            return (yield from branches(paths, bindings))
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            return (yield from walk_loop(node, bindings, exits, block))
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            bindings[node.id] = set()
        elif isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            bindings[node.name] = set()
        elif isinstance(node, ast.MatchMapping) and node.rest:
            bindings[node.rest] = set()
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            bind_import(node, bindings)
        elif isinstance(node, ast.Call) and (callees := call_targets(node.func, bindings)):
            yield node, callees
        if isinstance(node, (ast.With, ast.AsyncWith)):
            return (yield from walk_with(node, bindings, exits, suppressible, block))
        if isinstance(node, (ast.ExceptHandler, ast.match_case)):
            return (yield from block(ast.iter_child_nodes(node), bindings))
        for child in ast.iter_child_nodes(node):
            yield from visit(child, bindings)
        if isinstance(node, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            exits.append((node, bindings.copy()))
            return True
        return False

    yield from block([scope.body] if isinstance(scope, ast.Lambda) else scope.body, aliases)
    # Methods close over the class's parent. Deferred bodies see even late imports.
    for child, bindings in nested:
        yield from python_calls(child, enclosing if isinstance(scope, ast.ClassDef) else bindings)


def python_issues(path: Path, source: str) -> Iterator[tuple[int, str, str]]:
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type != tokenize.COMMENT:
            continue
        matches = list(SUPPRESSION.finditer(token.string))
        for i, match in enumerate(matches):
            end = matches[i + 1].start() if i + 1 < len(matches) else len(token.string)
            if not re.search(r"[a-zA-Z]{2}", token.string[match.end() : end]):
                yield token.start[0], "suppression", token.line.strip()

    lines = source.split("\n")
    tree = ast.parse(source, filename=str(path))
    calls: dict[ast.Call, set[str]] = {}
    for call, targets in python_calls(tree, {}):
        calls.setdefault(call, set()).update(targets)
    for call, targets in calls.items():
        subprocess_call = any(t.startswith("subprocess.") for t in targets)
        if not targets.intersection({"time.sleep", "os.system"}) and not subprocess_call:
            continue
        statement = (
            lines[call.lineno - 1].strip() if call.lineno == call.end_lineno else ast.unparse(call)
        )
        if "time.sleep" in targets and "tests" in path.parts:
            yield call.lineno, "sleep", statement
        if "os.system" in targets:
            yield call.lineno, "os.system", statement
        if not subprocess_call:
            continue
        kwargs = {kw.arg: kw.value for kw in call.keywords}
        shell = kwargs.get("shell")
        if isinstance(shell, ast.Constant) and shell.value is True:
            yield call.lineno, "shell=True", statement
        if targets & {
            "subprocess.call",
            "subprocess.run",
            "subprocess.check_call",
            "subprocess.check_output",
        } and (path.is_relative_to("src/simbox") or path.is_relative_to("simbox")):
            timeout = kwargs.get("timeout")
            if timeout is None or (isinstance(timeout, ast.Constant) and timeout.value is None):
                yield call.lineno, "missing-timeout", statement


RUST_LITERAL = re.compile(
    r"//[^\n]*|/\*.*?\*/|'(?:[^'\\\n]|\\.)'|" r'\bb?r(#*)".*?"\1|"(?:[^"\\]|\\.)*"',
    re.S,
)


def closing_offset(code: str, start: int, delimiters: str) -> int:
    depth = 0
    for token in re.compile(f"[{delimiters}]").finditer(code, start):
        depth += 1 if token[0] == delimiters[0] else -1
        if depth == 0:
            return token.end()
    return len(code)


TEST_CFG = r"cfg\s*\(\s*(?:test|(?:all|any)\s*\(\s*(?:[^\]]*,\s*)?test\s*(?:,[^\]]*)?\))\s*\)"


def rust_test_file(path: Path, seen: set[Path] | None = None) -> bool:
    if "tests" in path.parts or path.name == "tests.rs" or path.name.endswith("_tests.rs"):
        return True
    visited = set() if seen is None else seen
    if path in visited:
        return False
    visited.add(path)
    module = path.parent.name if path.name == "mod.rs" else path.stem
    directory = path.parent.parent if path.name == "mod.rs" else path.parent
    parents = [directory / "mod.rs", directory.parent / f"{directory.name}.rs"]
    if directory.name == "src":
        parents = [directory / "lib.rs", directory / "main.rs"]
    vis = r"(?:pub(?:\s*\([^)]*\))?\s+)?"
    attrs = r"(?:#\s*\[[^\]]*\]\s*)*"
    test_decl = rf"#\s*\[\s*{TEST_CFG}\s*\]\s*{attrs}{vis}mod\s+{re.escape(module)}\s*;"
    plain_decl = rf"\b{vis}mod\s+{re.escape(module)}\s*;"
    for parent in parents:
        file = ROOT / parent
        if not file.is_file() or file.is_symlink():
            continue
        parent_code = RUST_LITERAL.sub(" ", file.read_text(encoding="utf-8"))
        if re.search(test_decl, parent_code):
            return True
        if re.search(plain_decl, parent_code) and (
            rust_file_cfg_test(parent_code) or rust_test_file(parent, visited)
        ):
            return True
    return False


def rust_file_cfg_test(code: str) -> bool:
    depth = 0
    for token in re.finditer(rf"[{{}}]|#!\s*\[\s*{TEST_CFG}\s*\]", code):
        if token[0] == "{":
            depth += 1
        elif token[0] == "}":
            depth = max(0, depth - 1)
        elif depth == 0:
            return True
    return False


def rust_test_ranges(code: str) -> Iterator[tuple[int, int]]:
    for attr in re.finditer(rf"#\s*\[\s*(?:{TEST_CFG}|test)\s*\]\s*[^;{{]*{{", code):
        yield attr.start(), closing_offset(code, attr.end() - 1, "{}")
    opens: list[int] = []
    for token in re.finditer(rf"[{{}}]|#!\s*\[\s*{TEST_CFG}\s*\]", code):
        if token[0] == "{":
            opens.append(token.start())
        elif token[0] == "}":
            if opens:
                opens.pop()
        elif opens:
            yield opens[-1], closing_offset(code, opens[-1], "{}")


def rust_use_paths(prefix: str, expr: str, level: int = 0) -> Iterator[tuple[str, str]]:
    expr = expr.strip()
    if not prefix:
        expr = expr.removeprefix("::").lstrip()
    if not expr or level >= 128:
        return
    if expr.startswith("{") and expr.endswith("}"):
        depth = 0
        start = 1
        for idx in range(1, len(expr) - 1):
            ch = expr[idx]
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
            elif ch == "," and depth == 0:
                yield from rust_use_paths(prefix, expr[start:idx], level + 1)
                start = idx + 1
        yield from rust_use_paths(prefix, expr[start:-1], level + 1)
        return
    brace = expr.find("{")
    if brace > 0:
        head = "".join(expr[:brace].split())
        yield from rust_use_paths(f"{prefix}{head}", expr[brace:], level + 1)
        return
    if match := re.fullmatch(r"((?:\w+\s*::\s*)*(?:\w+|\*))(?:\s+as\s+(\w+))?", expr):
        full = f"{prefix}{''.join(match[1].split())}"
        full = full.removesuffix("::self")
        leaf = full.rsplit("::", 1)[-1]
        yield full, match[2] or leaf


RUST_ARGS = re.compile(r"\s*(?:<[^;{]*?>\s*)?\(")
RUST_SLEEP_MODULES = ("std::thread", "tokio::time", "async_std::task")


def rust_path(module: str, path: str) -> str:
    if path.startswith("self::"):
        return f"{module}::{path.removeprefix('self::')}"
    if not path.startswith("super::"):
        return path
    while path.startswith("super::"):
        module = module.rpartition("::")[0]
        path = path.removeprefix("super::")
    return f"{module}::{path}"


def rust_target(
    scope: ChainMap[str, str], modules: dict[str, ChainMap[str, str]], path: str
) -> str:
    root, *parts = path.split("::")
    target = scope.get(root, root if root in modules else "")
    for part in parts:
        if target not in modules:
            return ""
        target = modules[target].get(part, "")
    return target


def rust_sleeps(code: str) -> Iterator[re.Match[str]]:
    if "sleep" not in code:
        return

    # Rust use items apply throughout their block, but not in child modules.
    scope: ChainMap[str, str] = ChainMap()
    module = "crate"
    modules = {module: scope}
    sleeps = set()
    for library in RUST_SLEEP_MODULES:
        root, name = library.split("::")
        modules[root] = ChainMap({name: library})
        modules[library] = ChainMap({"sleep": f"{library}::sleep"})
        sleeps.add(f"{library}::sleep")
    parents = []
    imports = []
    calls = []
    locals_in_scope: set[str] = set()
    parameters: set[str] = set()
    pending_lets: dict[int, str] = {}
    for token in re.finditer(
        r"\buse(?=\s|::|\{)\s*+(?!<)(?P<items>[^;]+);"
        r"|\bmod\s+(?P<module>\w+)\s*[{;]|[{}]|\bfn\s+(?P<fn>\w+)"
        r"|\blet\s+(?:mut\s+)?(?P<binding>\w+)\s*(?::[^;=]+)?=|;"
        r"|\.\s*\w+\s*\(|\b(?P<call>\w+(?:\s*::\s*\w+)*)\s*\(",
        code,
    ):
        if items := token["items"]:
            for full, alias in rust_use_paths("", items):
                if alias != "*":
                    scope[alias] = ""
                imports.append((scope, rust_path(module, full), alias))
        elif token["module"] and token[0].endswith(";"):
            scope[token["module"]] = ""
        elif token["module"] or token[0] == "{":
            parents.append((scope, module, locals_in_scope))
            if child := token["module"]:
                module = f"{module}::{child}"
                scope[child] = module
                locals_in_scope = set()
                scope = ChainMap()
                modules[module] = scope
            else:
                # Inner items take precedence over the enclosing block's live locals.
                if locals_in_scope:
                    scope = scope.new_child(dict.fromkeys(locals_in_scope, ""))
                scope = scope.new_child()
                locals_in_scope = parameters
                parameters = set()
        elif token[0] == "}" and parents:
            scope, module, locals_in_scope = parents.pop()
        elif token["fn"]:
            scope[token["fn"]] = ""
            if args := RUST_ARGS.match(code, token.end()):
                start = args.end() - 1
                signature = code[start : closing_offset(code, start, "()")]
                parameters = set(re.findall(r"[(,]\s*(?:mut\s+)?(\w+)\s*:(?!:)", signature))
        elif name := token["binding"]:
            pending_lets[len(parents)] = name
        elif token[0] == ";":
            parameters.clear()
            if name := pending_lets.pop(len(parents), ""):
                locals_in_scope.add(name)
        elif token["call"]:
            path = "".join(token["call"].split())
            if path not in locals_in_scope:
                calls.append((token, scope, rust_path(module, path)))
    # A forward chain can resolve one use per pass. Cycles cannot require more passes.
    for _ in range(len(imports)):
        changed = False
        for dest, full, alias in imports:
            if alias == "*":
                source = modules.get(rust_target(dest, modules, full.removesuffix("::*")))
                if source is not None:
                    for name, value in source.items():
                        if value and name not in dest.maps[0]:
                            dest[name] = value
                            changed = True
            elif not dest[alias] and (target := rust_target(dest, modules, full)):
                dest[alias] = target
                changed = True
        if not changed:
            break
    for call, bindings, path in calls:
        if (path == "thread::sleep" and "thread" not in bindings) or rust_target(
            bindings, modules, path
        ) in sleeps:
            yield call


def rust_issues(path: Path, source: str) -> Iterator[tuple[int, str, str]]:
    # Preserve offsets so we can inspect reasons in the original text.
    code = RUST_LITERAL.sub(lambda m: re.sub(r"[^\n]", " ", m[0]), source)
    lines = source.split("\n")
    for attr in re.finditer(r"#\s*!?\s*\[\s*allow\s*\([^)]*\)\s*\]", code):
        line = code.count("\n", 0, attr.start()) + 1
        above = lines[line - 2].strip() if line > 1 else ""
        after = source[attr.end() :].partition("\n")[0].strip()
        if re.search(r'\breason\s*=\s*"[^"]*\w', source[attr.start() : attr.end()]):
            continue
        if not any(re.match(r"(?://|/\*).*?[a-zA-Z]{2}", s) for s in (above, after)):
            yield line, "suppression", " ".join(attr[0].split())
    sleeps = list(rust_sleeps(code))
    if not sleeps:
        return
    tests = rust_test_file(path) or rust_file_cfg_test(code)
    ranges = [] if tests else list(rust_test_ranges(code))
    for match in sleeps:
        if tests or any(start <= match.start() < end for start, end in ranges):
            end = closing_offset(code, match.end() - 1, "()")
            line = code.count("\n", 0, match.start()) + 1
            call = source[match.start() : end]
            yield line, "sleep", " ".join(call.split()) if "\n" in call else lines[line - 1].strip()


def name_uses(node: ast.AST, own: dict[ast.AST, int]) -> Counter[str]:
    """Count names used below node. Fill own with how often each definition names itself."""
    if isinstance(node, ast.ImportFrom):
        # Importing or re-exporting is not a use, but an alias hides the name used later.
        return Counter(a.name for a in node.names if a.asname not in (None, a.name))
    if isinstance(node, ast.Assign) and "__all__" in {getattr(t, "id", "") for t in node.targets}:
        return Counter()
    uses: Counter[str] = Counter()
    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
        uses[node.id] += 1
    elif isinstance(node, ast.Attribute):
        uses[node.attr] += 1
    elif isinstance(node, ast.Constant) and isinstance(node.value, str):
        # Lazy loading and getattr refer to a definition by "name" or "module:name".
        uses[node.value.rpartition(":")[2]] += 1
    for child in ast.iter_child_nodes(node):
        uses.update(name_uses(child, own))
    if isinstance(node, DEFINITIONS):
        own[node] = uses[node.name]
    return uses


def decorator_name(node: ast.expr) -> str:
    target = node.func if isinstance(node, ast.Call) else node
    return ast.unparse(target).rpartition(".")[2]


def unused_definitions() -> Iterator[tuple[str, str, str, int]]:
    """Report package functions, methods and classes that only tests, or nothing, refer to."""
    trees = {
        path: ast.parse((ROOT / path).read_text(encoding="utf-8"))
        for path in sources()
        if path.suffix == ".py" and "tests" not in path.parts
    }
    own: dict[ast.AST, int] = {}
    uses: Counter[str] = Counter()
    for tree in trees.values():
        uses.update(name_uses(tree, own))
    bases: dict[str, set[str]] = {}
    for node in own:
        if isinstance(node, ast.ClassDef):
            # A dotted base stays dotted: logging.Handler is not this repository's Handler.
            names = {ast.unparse(b).partition("[")[0] for b in node.bases}
            bases.setdefault(node.name, set()).update(names)
    # A base class from outside the repository may call any method by name.
    external: set[str] = set()
    while found := {c for c, b in bases.items() if b - bases.keys() or b & external} - external:
        external |= found

    def visit(path: Path, node: ast.AST, cls: str = "") -> Iterator[tuple[str, str, str, int]]:
        if isinstance(node, DEFINITIONS):
            cls = node.name if isinstance(node, ast.ClassDef) else ""
        for child in ast.iter_child_nodes(node):
            if (
                isinstance(child, DEFINITIONS)
                and uses[child.name] == own[child]
                and cls not in external
                and PLAIN_DECORATORS.issuperset(map(decorator_name, child.decorator_list))
                and not re.fullmatch(r"__\w+__", child.name)
            ):
                yield str(path), "unused-definition", child.name, child.lineno
            else:
                yield from visit(path, child, cls)

    for path, tree in trees.items():
        if path.is_relative_to("src/simbox"):
            yield from visit(path, tree)


def sources() -> Iterator[Path]:
    git = shutil.which("git")
    if not git:
        sys.exit("git is required to enumerate sources")
    paths = subprocess.check_output(
        [git, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "*.py", "*.rs"],
        cwd=ROOT,
        timeout=30,
    )
    for name in paths.split(b"\0"):
        if name:
            path = Path(os.fsdecode(name))
            if (ROOT / path).is_file() and not (ROOT / path).is_symlink():
                yield path


def findings() -> Iterator[tuple[str, str, str, int]]:
    for path in sources():
        source = (ROOT / path).read_text(encoding="utf-8")
        check = python_issues if path.suffix == ".py" else rust_issues
        lines = source.split("\n")
        for line, rule, statement in check(path, source):
            context = next(
                (
                    s.strip()
                    for s in reversed(lines[:line])
                    if re.match(r"\s*(?:async )?(?:def|fn) ", s)
                ),
                "",
            )
            key = (
                statement
                if path.suffix == ".rs" and rule == "suppression"
                else f"{context}\n{statement}"
            )
            fingerprint = hashlib.sha256(key.encode()).hexdigest()[:10]
            yield str(path), rule, fingerprint, line


def main() -> int:
    errors = []
    for name in ("AGENTS.md", "COMMON_ISSUES.md"):
        data = (ROOT / name).read_bytes()
        lines = len(data.splitlines())
        if lines > 150 or len(data) > 8192:
            errors.append(f"{name}: {lines} lines, {len(data)} bytes (max 150 lines, 8192 bytes)")

    allowed = Counter(
        (path, rule, key)
        for path, rule, *keys in (row.split() for row in LEGACY.strip().splitlines())
        for key in keys
    )
    for path, rule, key, line in chain(findings(), unused_definitions()):
        if allowed[path, rule, key]:
            allowed[path, rule, key] -= 1
        else:
            name = f" {key}" if rule == "unused-definition" else ""
            errors.append(f"{path}:{line}: {rule}{name}")
    for path, rule, key in allowed.elements():
        errors.append(f"{path}: remove stale {rule} exception {key}")
    for error in errors:
        sys.stderr.write(error + "\n")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())

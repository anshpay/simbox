"""Exercise the actual artifact selection and checksum steps with synthetic builds."""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path
from typing import Any

import pytest
import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github/workflows"
TARGETS = (
    "x86_64-unknown-linux-gnu",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
    "aarch64-apple-darwin",
    "x86_64-apple-darwin",
)


def jobs(workflow: str) -> dict[str, Any]:
    return yaml.safe_load((WORKFLOWS / workflow).read_text())["jobs"]


def test_native_python_and_uninstalled_source_versions_match(tmp_path: Path) -> None:
    root = WORKFLOWS.parents[1]
    cargo = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]
    project = tomllib.loads((root / "pyproject.toml").read_text())["project"]
    # Keep both editable installs and src/simbox.egg-info out of the import path.
    package = tmp_path / "simbox"
    package.mkdir()
    shutil.copyfile(root / "src/simbox/__init__.py", package / "__init__.py")
    source = subprocess.check_output(
        [sys.executable, "-E", "-S", "-c", "import simbox; print(simbox.get_version())"],
        cwd=tmp_path,
        timeout=10,
        text=True,
    )
    server = json.loads((root / "server.json").read_text())
    published = {server["version"], *(p["version"] for p in server["packages"])}
    assert published == {source.strip()} == {project["version"]} == {cargo["version"]}


def promote(root: Path, version: str) -> int:
    steps = jobs("release.yml")["build-and-verify"]["steps"]
    step = next(s for s in steps if "diff - SHA256SUMS.txt" in s.get("run", ""))
    return subprocess.run(
        ["bash", "-ec", step["run"]],
        env={**os.environ, "GITHUB_REF_NAME": version},
        cwd=root,
        timeout=5,
        check=False,
    ).returncode


def test_python_only_maintenance_release(tmp_path: Path) -> None:
    dist = tmp_path / "dist"
    dist.mkdir()
    wheel = dist / "simbox-0.1.7-py3-none-any.whl"
    wheel.write_bytes(b"pure")
    assert promote(tmp_path, "v0.1.7") == 0
    assert wheel.name in (dist / "SHA256SUMS.txt").read_text()


def _run_pypi_verification(
    tmp_path: Path,
    artifact_names: tuple[str, ...],
    json_responses: list[str],
    simple_responses: list[str],
) -> tuple[subprocess.CompletedProcess[str], list[str], list[str]]:
    workflow = jobs("release.yml")
    steps = workflow["publish-pypi"]["steps"]
    publisher = next(s for s in steps if "gh-action-pypi-publish" in s.get("uses", ""))
    assert publisher["with"]["skip-existing"] is True
    assert workflow["verify-install"]["needs"] == "publish-pypi"
    verify = next(s for s in steps if s.get("name") == "Verify published PyPI file digests")
    dist = tmp_path / "dist"
    dist.mkdir()
    json_files = []
    simple_files = []
    for name in artifact_names:
        (dist / name).write_bytes(name.encode())
        digest = hashlib.sha256(name.encode()).hexdigest()
        json_files.append({"filename": name, "digests": {"sha256": digest}})
        simple_files.append({"filename": name, "hashes": {"sha256": digest}})
    wrong_json = {"filename": json_files[-1]["filename"], "digests": {"sha256": "0" * 64}}
    for key, urls in {
        "complete": json_files,
        "partial": json_files[:1],
        "other_only": json_files[1:],
        "wrong": [wrong_json],  # The missing wheel must not hide the sdist mismatch.
        "duplicate": [*json_files, wrong_json],
    }.items():
        (tmp_path / f"json_{key}").write_text(json.dumps({"urls": urls}))
    (tmp_path / "json_invalid").write_text("{")

    wrong_simple = {"filename": simple_files[-1]["filename"], "hashes": {"sha256": "0" * 64}}
    for key, entries in {
        "complete": simple_files,
        "partial": simple_files[:1],
        "partial_four": simple_files[:-1],
        "wrong": [*simple_files[:-1], wrong_simple],
        "duplicate": [*simple_files, wrong_simple],
    }.items():
        (tmp_path / f"simple_{key}").write_text(
            json.dumps({"meta": {"api-version": "1.1"}, "name": "simbox", "files": entries})
        )
    (tmp_path / "simple_invalid").write_text("{")

    # Replay snapshots without network access or real backoff. Repeat the last
    # response to exercise exhaustion even when PyPI keeps serving stale data.
    stub = """
    exec 3<json_queue
    exec 4<simple_queue
    sleep() { :; }
    curl() {
        local out="" url="" prev="" arg
        for arg in "$@"; do
            if [[ "$prev" == "-o" ]]; then out="$arg"; fi
            prev="$arg"
            url="$arg"
        done
        if [[ "$url" == *"/simple/simbox/"* ]]; then
            echo "$@" >> simple_requests
            read -r response <&4 || response=$LAST_SIMPLE_RESPONSE
            if [[ $response == [0-9][0-9][0-9] ]]; then echo "$response"; return; fi
            cp "simple_${response}" "$out"
            echo 200
        else
            echo "$@" >> json_requests
            read -r response <&3 || response=$LAST_JSON_RESPONSE
            if [[ $response == [0-9][0-9][0-9] ]]; then echo "$response"; return; fi
            cp "json_${response}" "$out"
            echo 200
        fi
    }
    """
    (tmp_path / "json_queue").write_text("\n".join(json_responses) + "\n")
    (tmp_path / "simple_queue").write_text("\n".join(simple_responses) + "\n")
    result = subprocess.run(
        ["bash", "-ec", stub + verify["run"]],
        env={
            "PATH": os.environ["PATH"],
            "LC_ALL": "C",
            "GITHUB_REF_NAME": "v0.2.1",
            "LAST_JSON_RESPONSE": json_responses[-1],
            "LAST_SIMPLE_RESPONSE": simple_responses[-1],
        },
        cwd=tmp_path,
        timeout=5,
        text=True,
        capture_output=True,
        check=False,
    )
    json_calls = (
        (tmp_path / "json_requests").read_text().splitlines()
        if (tmp_path / "json_requests").exists()
        else []
    )
    simple_calls = (
        (tmp_path / "simple_requests").read_text().splitlines()
        if (tmp_path / "simple_requests").exists()
        else []
    )
    return result, json_calls, simple_calls


@pytest.mark.parametrize(
    ("responses", "success", "requests"),
    [
        (["complete"], True, 1),
        (["404", "partial", "complete"], True, 3),
        (["503", "complete"], True, 2),
        (["429", "complete"], False, 1),
        (["partial"], False, 6),
        (["partial", "other_only"], False, 6),
        (["wrong", "complete"], False, 1),
        (["duplicate", "complete"], False, 1),
        (["invalid"], False, 1),
    ],
)
def test_pypi_verification(
    tmp_path: Path, responses: list[str], success: bool, requests: int
) -> None:
    result, json_calls, simple_calls = _run_pypi_verification(
        tmp_path,
        ("simbox-0.2.1-py3-none-any.whl", "simbox-0.2.1.tar.gz"),
        responses,
        ["complete"],
    )
    assert (result.returncode == 0) == success
    assert len(json_calls) == requests
    assert all("https://pypi.org/pypi/simbox/0.2.1/json" in call for call in json_calls)
    assert len(simple_calls) == (1 if success else 0)


@pytest.mark.parametrize(
    ("simple_responses", "success", "simple_requests"),
    [
        (["complete"], True, 1),
        (["partial", "partial_four", "complete"], True, 3),
        (["404", "503", "complete"], True, 3),
        (["429", "complete"], False, 1),
        (["wrong", "complete"], False, 1),
        (["duplicate", "complete"], False, 1),
        (["invalid", "complete"], False, 1),
        (["partial"], False, 6),
    ],
)
def test_pypi_simple_index_verification(
    tmp_path: Path, simple_responses: list[str], success: bool, simple_requests: int
) -> None:
    five_artifacts = (
        "simbox-0.2.1-py3-none-any.whl",
        "simbox-0.2.1-py3-none-manylinux_2_28_x86_64.whl",
        "simbox-0.2.1-py3-none-macosx_14_0_arm64.whl",
        "simbox-0.2.1-py3-none-macosx_14_0_x86_64.whl",
        "simbox-0.2.1.tar.gz",
    )
    result, json_calls, simple_calls = _run_pypi_verification(
        tmp_path,
        five_artifacts,
        ["complete"],
        simple_responses,
    )
    assert (result.returncode == 0) == success
    assert len(json_calls) == 1
    assert len(simple_calls) == simple_requests
    assert all("https://pypi.org/simple/simbox/" in call for call in simple_calls)
    assert all("application/vnd.pypi.simple.v1+json" in call for call in simple_calls)


@pytest.mark.parametrize(
    ("mode", "outcomes", "success", "expected_uv_calls", "expected_sleeps"),
    [
        ("pypi", ["transient", "transient", "ok"], True, 3, 2),
        ("pypi", ["transient"], False, 6, 5),
        ("pypi", ["non_transient", "ok"], False, 1, 0),
        ("pypi", ["tamper", "ok"], False, 1, 0),
        ("local", ["ok"], True, 1, 0),
        ("local", ["transient", "ok"], False, 1, 0),
    ],
)
def test_v2_install_retry_behavior(
    tmp_path: Path,
    mode: str,
    outcomes: list[str],
    success: bool,
    expected_uv_calls: int,
    expected_sleeps: int,
) -> None:
    repo_root = WORKFLOWS.parents[1]
    install_script = repo_root / ".github/scripts/v2-install.sh"

    system = platform.system()
    machine = platform.machine()
    if system == "Linux" and machine == "x86_64":
        wheel_platform = "manylinux_2_28"
    elif system == "Darwin" and machine in {"arm64", "x86_64"}:
        wheel_platform = "macosx_14_0"
    else:
        pytest.skip(f"Unsupported host platform for v2-install.sh test: {system}-{machine}")

    work_root = tmp_path / "repo"
    work_root.mkdir()
    (work_root / "pyproject.toml").write_text('[project]\nversion = "0.2.1"\n')
    e2e_dir = work_root / "crates/simbox-cli/tests"
    e2e_dir.mkdir(parents=True)
    (e2e_dir / "release-e2e.sh").write_text("#!/usr/bin/env bash\nexit 0\n")

    expected_bin_body = (
        "#!/usr/bin/env bash\n"
        'if [[ "${1:-}" == "--version" ]]; then echo "simbox 0.2.1"; exit 0; fi\n'
        'if [[ "${1:-}" == "completion" ]]; then echo "true"; exit 0; fi\n'
        "exit 0\n"
    )
    expected_bin = tmp_path / "expected-simbox"
    expected_bin.write_text(expected_bin_body)
    expected_bin.chmod(expected_bin.stat().st_mode | stat.S_IXUSR)

    dist = tmp_path / "dist"
    dist.mkdir()
    wheel_path = dist / f"simbox-0.2.1-py3-none-{wheel_platform}_{machine}.whl"
    with zipfile.ZipFile(wheel_path, "w") as zf:
        zf.writestr("simbox-0.2.1.data/scripts/simbox", expected_bin_body)

    fake_bin = tmp_path / "fakebin"
    fake_bin.mkdir()
    queue_file = tmp_path / "uv_queue"
    queue_file.write_text("\n".join(outcomes) + "\n")
    uv_log = tmp_path / "uv_calls.log"
    sleep_log = tmp_path / "sleep_calls.log"

    fake_uv = fake_bin / "uv"
    fake_uv.write_text(
        f"#!/usr/bin/env bash\n"
        f"set -euo pipefail\n"
        f'echo "$*" >> "{uv_log}"\n'
        f'outcome=$(head -n 1 "{queue_file}")\n'
        f'if (( $(wc -l < "{queue_file}") > 1 )); then\n'
        f'  tail -n +2 "{queue_file}" > "{queue_file}.tmp"\n'
        f'  mv "{queue_file}.tmp" "{queue_file}"\n'
        f"fi\n"
        f'mkdir -p "$UV_TOOL_BIN_DIR"\n'
        f'case "$outcome" in\n'
        f"  ok)\n"
        f'    cp "{expected_bin}" "$UV_TOOL_BIN_DIR/simbox"\n'
        f'    chmod +x "$UV_TOOL_BIN_DIR/simbox"\n'
        f"    exit 0\n"
        f"    ;;\n"
        f"  tamper)\n"
        f'    printf "#!/usr/bin/env bash\\necho wrong\\n" > "$UV_TOOL_BIN_DIR/simbox"\n'
        f'    chmod +x "$UV_TOOL_BIN_DIR/simbox"\n'
        f"    exit 0\n"
        f"    ;;\n"
        f"  transient)\n"
        f'    echo "Because there is no version of simbox==0.2.1" >&2\n'
        f"    exit 1\n"
        f"    ;;\n"
        f"  non_transient)\n"
        f'    echo "error: hash mismatch for simbox-0.2.1.whl" >&2\n'
        f"    exit 1\n"
        f"    ;;\n"
        f"  *) exit 99 ;;\n"
        f"esac\n"
    )
    fake_uv.chmod(fake_uv.stat().st_mode | stat.S_IXUSR)

    fake_sleep = fake_bin / "sleep"
    fake_sleep.write_text(f'#!/usr/bin/env bash\necho "$*" >> "{sleep_log}"\n')
    fake_sleep.chmod(fake_sleep.stat().st_mode | stat.S_IXUSR)

    env = {
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "LC_ALL": "C",
        "GITHUB_REF_NAME": "v0.2.1",
    }
    result = subprocess.run(
        ["bash", str(install_script), str(dist), mode],
        cwd=work_root,
        env=env,
        timeout=10,
        text=True,
        capture_output=True,
        check=False,
    )
    assert (result.returncode == 0) == success, result.stderr
    uv_calls = uv_log.read_text().splitlines() if uv_log.exists() else []
    sleep_calls = sleep_log.read_text().splitlines() if sleep_log.exists() else []
    assert len(uv_calls) == expected_uv_calls
    assert len(sleep_calls) == expected_sleeps
    if mode == "pypi":
        assert all("--refresh-package simbox" in call for call in uv_calls)
        assert all("--default-index https://pypi.org/simple" in call for call in uv_calls)
        assert all(call == "10" for call in sleep_calls)
    else:
        assert all("--refresh-package" not in call for call in uv_calls)
        assert all("--no-index --find-links" in call for call in uv_calls)


@pytest.mark.parametrize("fault", ["none", "tamper", "missing", "version", "extra", "manifest"])
def test_promote_verified_nightly(tmp_path: Path, fault: str) -> None:
    nightly = tmp_path / "nightly"
    nightly.mkdir()
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "simbox-0.2.0.tar.gz").write_bytes(b"sdist")
    (dist / "simbox-0.2.0-py3-none-any.whl").write_bytes(b"pure")
    workflow = jobs("v2-nightly.yml")
    matrix = [
        row
        for job in ("native", "native-apple-chip")
        for row in workflow[job]["strategy"]["matrix"]["include"]
    ]
    assert {row["target"] for row in matrix} == set(TARGETS)
    for target in TARGETS:
        (nightly / f"simbox-{target}").write_bytes(target.encode())
        (nightly / f"simbox-0.2.0-py3-none-{target}.whl").write_bytes(b"mixed")
    bundle = next(s for s in workflow["bundle"]["steps"] if "run" in s)
    subprocess.run(["bash", "-ec", bundle["run"]], cwd=nightly, timeout=5, check=True)
    binary = nightly / f"simbox-{TARGETS[0]}"
    if fault == "missing":
        binary.unlink()
    elif fault == "tamper":
        binary.write_bytes(b"changed")
    elif fault == "extra":
        (nightly / "simbox-0.2.0-extra.whl").write_bytes(b"extra")
    elif fault == "manifest":
        (nightly / "SHA256SUMS.txt").write_bytes(b"")
    tag = "v0.2.1" if fault == "version" else "v0.2.0"
    assert (promote(tmp_path, tag) == 0) == (fault == "none")
    if fault == "none":
        assert len((dist / "SHA256SUMS.txt").read_text().splitlines()) == 12
        assert (dist / binary.name).read_bytes() == binary.read_bytes()
    else:
        assert not (dist / binary.name).exists()


@pytest.mark.parametrize("fault", ["none", "tamper", "unlisted"])
def test_installer_requires_a_matching_checksum(tmp_path: Path, fault: str) -> None:
    release = tmp_path / "release"
    release.mkdir()
    asset = release / "simbox-aarch64-unknown-linux-musl"
    asset.write_text("#!/bin/sh\necho new\n")
    name = "other" if fault == "unlisted" else asset.name
    digest = hashlib.sha256(asset.read_bytes()).hexdigest()
    (release / "SHA256SUMS.txt").write_text(f"{digest}  {name}\n")
    if fault == "tamper":
        asset.write_text("#!/bin/sh\necho evil\n")
    stubs = {
        "uname": 'case "$1" in -s) echo Linux ;; -m) echo aarch64 ;; esac',
        "curl": f"""while [ "$1" != -o ]; do shift; done; cp "{release}/${{4##*/}}" "$2" """,
    }
    for command, body in stubs.items():
        stub = tmp_path / command
        stub.write_text(f"#!/bin/sh\n{body}\n")
        stub.chmod(0o755)
    installed = tmp_path / "bin/simbox-v2"
    installed.parent.mkdir()
    installed.write_text("previous")
    result = subprocess.run(
        ["sh", str(WORKFLOWS.parents[1] / "install.sh")],
        env={
            "PATH": f"{tmp_path}:{os.environ['PATH']}",
            "SIMBOX_INSTALL_DIR": str(tmp_path / "bin"),
        },
        timeout=10,
        capture_output=True,
        check=False,
    )
    assert (result.returncode == 0) == (fault == "none"), result.stderr
    assert installed.read_bytes() == (asset.read_bytes() if fault == "none" else b"previous")
    assert list(installed.parent.iterdir()) == [installed]

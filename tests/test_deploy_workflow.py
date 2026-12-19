"""Contracts for native container smoke tests and digest-only GHCR publication."""

from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/docker.yml"
JOBS = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))["jobs"]
BUILD = JOBS["build-and-publish"]
PUBLISH = JOBS["publish"]
NEEDS = {"templates", "build-and-publish"}


def build_inputs(action: str) -> dict[str, Any]:
    (step,) = [s for s in BUILD["steps"] if s.get("uses", "").startswith(action + "@")]
    return step["with"]


def test_cloud_compatibility_requires_all_smoke_tests() -> None:
    gate = JOBS["cloud-compatibility"]
    assert gate.get("name", "cloud-compatibility") == "cloud-compatibility"
    assert gate["if"] == "always()"
    assert set(gate["needs"]) == NEEDS
    (check,) = gate["steps"]
    assert check["env"] == {
        "TEMPLATES": "${{ needs.templates.result }}",
        "IMAGES": "${{ needs.build-and-publish.result }}",
    }
    for templates, images in (
        ("success", "success"),
        ("failure", "success"),
        ("success", "skipped"),
    ):
        result = subprocess.run(
            ["bash", "-c", check["run"]],
            env={"TEMPLATES": templates, "IMAGES": images},
            timeout=5,
            check=False,
        )
        assert (result.returncode == 0) == (templates == images == "success")


def test_native_build_matrix_and_artifacts() -> None:
    assert BUILD["runs-on"] == "${{ matrix.runner }}"
    assert not BUILD.get("continue-on-error")
    assert BUILD["strategy"]["fail-fast"] is False
    rows = BUILD["strategy"]["matrix"]["include"]
    assert len(rows) == 4
    for target, flavor, suffix in (("runtime", "latest", ""), ("gpu", "gpu", "-gpu")):
        for arch, runner in (("amd64", "ubuntu-24.04"), ("arm64", "ubuntu-24.04-arm")):
            assert {
                "target": target,
                "arch": arch,
                "platform": f"linux/{arch}",
                "runner": runner,
                "flavor": flavor,
                "suffix": suffix,
            } in rows

    build = build_inputs("docker/build-push-action")
    assert build["platforms"] == "${{ matrix.platform }}"
    assert build["target"] == "${{ matrix.target }}"
    assert build["load"] is True
    assert not build.get("push")
    assert "matrix.arch" in build["cache-from"]
    assert "matrix.arch" in build["cache-to"]
    assert "${{ matrix.arch }}" in build_inputs("actions/cache")["key"]
    upload = build_inputs("actions/upload-artifact")
    assert upload["name"] == "tested-image-${{ matrix.target }}-${{ matrix.arch }}"
    steps = BUILD["steps"]
    smoke = next(s for s in steps if "deploy-smoke.sh" in s.get("run", ""))
    export = next(s for s in steps if "docker save" in s.get("run", ""))
    assert smoke["env"]["IMAGE_TAGS"] == export["env"]["IMAGE_TAGS"] == build["tags"]
    assert "if" not in smoke and not smoke.get("continue-on-error")
    assert steps.index(smoke) < steps.index(export)
    assert "sha256sum image.tar image-id.txt tags.txt > checksums.sha256" in export["run"]


def test_publish_only_consumes_tested_artifacts_on_push() -> None:
    assert PUBLISH["if"] == "github.event_name == 'push'"
    assert set(PUBLISH["needs"]) == NEEDS
    assert PUBLISH["strategy"]["matrix"] == {"target": ["runtime", "gpu"]}
    assert PUBLISH["permissions"] == {"packages": "write"}
    steps = PUBLISH["steps"]
    assert not any("build-push-action" in s.get("uses", "") for s in steps)
    downloads = [s["with"] for s in steps if s.get("uses", "").startswith("actions/download-")]
    for arch in ("amd64", "arm64"):
        assert {
            "name": "tested-image-${{ matrix.target }}-" + arch,
            "path": "${{ runner.temp }}/tested-image/" + arch,
            "digest-mismatch": "error",
        } in downloads
    verify, publish = [s["run"] for s in steps if "run" in s]
    assert steps.index(next(s for s in steps if s.get("run") == verify)) < steps.index(
        next(s for s in steps if s.get("uses", "").startswith("docker/login-action@"))
    )
    stage = "tested-${{ matrix.target }}-$GITHUB_SHA-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT-$arch"
    assert stage in verify and stage in publish
    assert "docker push" not in verify
    assert "for arch in amd64 arm64" in publish
    assert "docker build " not in publish
    assert "RepoDigests" in publish
    assert ".config.digest == $id" in publish
    assert (
        'imagetools create -t "$tag" "$repo@${digest[amd64]}" "$repo@${digest[arm64]}"' in publish
    )
    assert "done < amd64/tags.txt" in publish
    assert 'imagetools inspect --raw "$tag"' in publish
    assert '[["linux", "amd64", $amd64], ["linux", "arm64", $arm64]]' in publish


@pytest.mark.parametrize("arch", ["amd64", "arm64"])
@pytest.mark.parametrize("fault", ["none", "checksum", "id", "platform", "tags", "repository"])
def test_verify_before_login(tmp_path: Path, arch: str, fault: str) -> None:
    """Run the actual Bash checks with local archives and a stub Docker daemon."""
    for platform in ("amd64", "arm64"):
        folder = tmp_path / platform
        folder.mkdir()
        error = fault if platform == arch else "none"
        repo = "other" if fault == "repository" else "simbox"
        tags = f"ghcr.io/owner/{repo}:latest\n"
        if error != "tags":
            tags += f"ghcr.io/owner/{repo}:sha-123\n"
        image_id = "sha256:" + ("a" if platform == "amd64" else "b") * 64
        loaded = "linux/other" if error == "platform" else f"linux/{platform}"
        (folder / "image.tar").write_text(f"{image_id} {loaded}\n")
        (folder / "tags.txt").write_text(tags)
        (folder / "image-id.txt").write_text("sha256:" + "c" * 64 if error == "id" else image_id)
        checksums = "".join(
            f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n"
            for path in folder.iterdir()
        )
        if error == "checksum":
            checksums = "0" * 64 + checksums[64:]
        (folder / "checksums.sha256").write_text(checksums)

    verify = next(s["run"] for s in PUBLISH["steps"] if "run" in s)
    stub = """
    docker() {
        case "$1" in
            load) cp "$3" loaded ;;
            image) cat loaded ;;
            tag) echo "$3" >> staged ;;
            *) exit 1 ;;
        esac
    }
    """
    result = subprocess.run(
        ["bash", "-c", stub + verify.replace("${{ matrix.target }}", "runtime")],
        cwd=tmp_path,
        env={
            "REGISTRY": "ghcr.io",
            "IMAGE_NAME": "Owner/Simbox",
            "GITHUB_SHA": "123",
            "GITHUB_RUN_ID": "87",
            "GITHUB_RUN_ATTEMPT": "2",
        },
        timeout=5,
        check=False,
    )
    assert (result.returncode == 0) == (fault == "none")
    if fault == "none":
        assert (tmp_path / "staged").read_text().splitlines() == [
            "ghcr.io/owner/simbox:tested-runtime-123-87-2-amd64",
            "ghcr.io/owner/simbox:tested-runtime-123-87-2-arm64",
        ]


def test_actions_are_pinned() -> None:
    for job in JOBS.values():
        for step in [job, *job.get("steps", [])]:
            if "uses" in step:
                assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", step["uses"])


@pytest.mark.parametrize(
    ("failure", "attempts", "success"),
    [("transient", 2, True), ("persistent", 3, False), ("denied", 1, False)],
)
def test_staging_push_retry(tmp_path: Path, failure: str, attempts: int, success: bool) -> None:
    """Only a transient unknown blob may recover before digest verification."""
    publish = PUBLISH["steps"][-1]["run"].replace("${{ matrix.target }}", "runtime")
    stub = """
    sleep() { :; }
    docker() {
        case "$1" in
            push)
                echo "$2" >> attempts
                if [[ "$FAULT" == denied ]]; then echo 'denied' >&2; return 1; fi
                if [[ "$FAULT" == transient && $(wc -l < attempts) -eq 2 ]]; then
                    return 0
                fi
                echo 'unknown blob' >&2
                return 1 ;;
            image) touch verified; exit 47 ;;
            *) exit 99 ;;
        esac
    }
    """
    result = subprocess.run(
        ["bash", "-c", stub + publish],
        cwd=tmp_path,
        env={
            "REGISTRY": "ghcr.io",
            "IMAGE_NAME": "Owner/Simbox",
            "GITHUB_SHA": "123",
            "GITHUB_RUN_ID": "87",
            "GITHUB_RUN_ATTEMPT": "2",
            "FAULT": failure,
        },
        timeout=5,
        check=False,
    )
    assert result.returncode == (47 if success else 1)
    assert (tmp_path / "verified").exists() == success
    assert (tmp_path / "attempts").read_text().splitlines() == [
        "ghcr.io/owner/simbox:tested-runtime-123-87-2-amd64"
    ] * attempts

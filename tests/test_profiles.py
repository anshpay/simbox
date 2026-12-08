from __future__ import annotations

import pytest

from simbox.errors import ProfileError
from simbox.profiles import (
    Accelerator,
    Architecture,
    PortForward,
    VmProfile,
    get_profile,
    list_profiles,
    recommend_resources,
    validate_profile_ports,
)


class TestPortForward:
    def test_valid_tcp_and_udp_specs(self) -> None:
        fwd = PortForward("tcp", "127.0.0.1", 8081, 8081, label="Metro")
        assert fwd.to_reims_spec() == "tcp:127.0.0.1:8081-:8081"
        assert fwd.to_qemu_hostfwd() == "hostfwd=tcp:127.0.0.1:8081-:8081"

        udp_fwd = PortForward("udp", "0.0.0.0", 5353, 5353)
        assert udp_fwd.to_reims_spec() == "udp:0.0.0.0:5353-:5353"

    @pytest.mark.parametrize("protocol", ["icmp", "TCP", "", "sctp"])
    def test_invalid_protocol_rejected(self, protocol: str) -> None:
        with pytest.raises(ProfileError):
            PortForward(protocol, "127.0.0.1", 8081, 8081)

    @pytest.mark.parametrize("bind", ["localhost", "192.168.1.1", "::1", ""])
    def test_invalid_bind_rejected(self, bind: str) -> None:
        with pytest.raises(ProfileError):
            PortForward("tcp", bind, 8081, 8081)

    @pytest.mark.parametrize("port", [0, -1, 65536, 99999, True, False])
    def test_invalid_ports_rejected(self, port: int) -> None:
        with pytest.raises(ProfileError):
            PortForward("tcp", "127.0.0.1", port, 8081)
        with pytest.raises(ProfileError):
            PortForward("tcp", "127.0.0.1", 8081, port)


class TestBuiltinProfiles:
    def test_list_profiles_returns_all_three(self) -> None:
        profiles = list_profiles()
        names = [p.name for p in profiles]
        assert names == ["macos27-arm64", "macos26-x64", "macos27-x64-hybrid"]

    def test_macos27_arm64_spec(self) -> None:
        p = get_profile("macos27-arm64")
        assert p.macos_version == "27.2.1"
        assert p.macos_build == "26B131"
        assert p.arch is Architecture.ARM64
        assert p.accelerator is Accelerator.TCG
        assert p.cpus == 4
        assert p.memory_gb == 8
        assert p.disk_gb == 120
        assert p.resolution == "1280x800"
        assert p.min_free_gb == 90
        assert p.ssh_port == 2222
        assert p.experimental is False
        assert [f.host_port for f in p.forwards] == [8081, 19000, 19001]

    def test_macos26_x64_spec(self) -> None:
        p = get_profile("macos26-x64")
        assert p.macos_version == "26.6"
        assert p.arch is Architecture.X86_64
        assert p.accelerator is Accelerator.KVM
        assert p.cpus == 8
        assert p.memory_gb == 8
        assert p.disk_gb == 100
        assert p.min_free_gb == 80
        assert p.ssh_port == 2223
        assert p.experimental is False

    def test_macos27_x64_hybrid_spec(self) -> None:
        p = get_profile("macos27-x64-hybrid")
        assert p.macos_version == "27.2.1"
        assert p.arch is Architecture.X86_64
        assert p.accelerator is Accelerator.KVM
        assert p.min_free_gb == 140
        assert p.ssh_port == 2224
        assert p.experimental is True

    def test_unknown_profile_raises(self) -> None:
        with pytest.raises(ProfileError, match="Unknown VM profile"):
            get_profile("macos99-quantum")

    @pytest.mark.parametrize("field", ["cpus", "memory_gb", "disk_gb", "min_free_gb"])
    @pytest.mark.parametrize("bad_value", [True, False])
    def test_profile_rejects_bool_resource_fields(self, field: str, bad_value: bool) -> None:
        kwargs = {
            "name": "bad-bool",
            "title": "Bad",
            "macos_version": "27.2.1",
            "macos_build": "26B131",
            "ios_sdk_target": "iOS 27",
            "arch": Architecture.ARM64,
            "accelerator": Accelerator.TCG,
            "vgpu_driver": "reims-vgpu",
            "cpus": 4,
            "memory_gb": 8,
            "disk_gb": 100,
            "resolution": "1280x800",
            "min_free_gb": 80,
            "ssh_port": 2222,
            "forwards": (),
        }
        kwargs[field] = bad_value
        with pytest.raises(ProfileError):
            VmProfile(**kwargs)


class TestPortValidation:
    def _make_profile(self, ssh_port: int, forwards: tuple[PortForward, ...]) -> VmProfile:
        return VmProfile(
            name="test-profile",
            title="Test",
            macos_version="27.2.1",
            macos_build="26B131",
            ios_sdk_target="iOS 27",
            arch=Architecture.X86_64,
            accelerator=Accelerator.KVM,
            vgpu_driver="reims-vgpu",
            cpus=4,
            memory_gb=8,
            disk_gb=80,
            resolution="1280x800",
            min_free_gb=60,
            ssh_port=ssh_port,
            forwards=forwards,
        )

    def test_collision_with_ssh_port_fails(self) -> None:
        profile = self._make_profile(
            ssh_port=2222,
            forwards=(PortForward("tcp", "127.0.0.1", 2222, 8081, "Conflict"),),
        )
        with pytest.raises(ProfileError, match="duplicate host port binding"):
            validate_profile_ports(profile)

    def test_duplicate_forward_port_fails(self) -> None:
        profile = self._make_profile(
            ssh_port=2222,
            forwards=(
                PortForward("tcp", "127.0.0.1", 8081, 8081, "Metro 1"),
                PortForward("tcp", "0.0.0.0", 8081, 8082, "Metro 2"),
            ),
        )
        with pytest.raises(ProfileError, match="duplicate host port binding"):
            validate_profile_ports(profile)

    def test_same_port_different_protocol_allowed(self) -> None:
        profile = self._make_profile(
            ssh_port=2222,
            forwards=(
                PortForward("tcp", "127.0.0.1", 8081, 8081),
                PortForward("udp", "127.0.0.1", 8081, 8081),
                PortForward("udp", "127.0.0.1", 2222, 2222),
            ),
        )
        validate_profile_ports(profile)


class TestRecommendResources:
    def test_ample_host_does_not_clamp(self) -> None:
        profile = get_profile("macos26-x64")
        rec = recommend_resources(profile, host_cpus=16, host_ram_gb=32.0)
        assert rec.cpus == 8
        assert rec.memory_gb == 8
        assert rec.clamped is False
        assert rec.notes == ()

    def test_tight_host_clamps_both_cpus_and_ram(self) -> None:
        profile = get_profile("macos26-x64")
        rec = recommend_resources(profile, host_cpus=6, host_ram_gb=8.0)
        assert rec.cpus == 4  # leaves 2 host CPUs
        assert rec.memory_gb == 4  # leaves 4 GiB host RAM
        assert rec.clamped is True
        assert len(rec.notes) == 2

    def test_very_small_host_keeps_minimum_one(self) -> None:
        profile = get_profile("macos27-arm64")
        rec = recommend_resources(profile, host_cpus=2, host_ram_gb=4.0)
        assert rec.cpus == 1
        assert rec.memory_gb == 2
        assert rec.clamped is True

    @pytest.mark.parametrize(
        ("host_cpus", "host_ram_gb"),
        [
            (0, 16.0),
            (-2, 16.0),
            (True, 16.0),
            (False, 16.0),
            (8, 0.0),
            (8, -4.0),
            (8, True),
            (8, False),
            (8, float("nan")),
            (8, float("inf")),
            (8, float("-inf")),
        ],
    )
    def test_invalid_host_inputs_raise(self, host_cpus: object, host_ram_gb: object) -> None:
        profile = get_profile("macos27-arm64")
        with pytest.raises(ProfileError):
            recommend_resources(profile, host_cpus=host_cpus, host_ram_gb=host_ram_gb)  # type: ignore[arg-type]

    def test_warns_when_single_cpu_or_sub_2gib_ram(self) -> None:
        profile = get_profile("macos27-arm64")
        rec = recommend_resources(profile, host_cpus=1, host_ram_gb=1.5)
        assert rec.cpus == 1
        assert rec.memory_gb == 1
        assert rec.clamped is True
        joined = " ".join(rec.notes)
        assert "1 CPU" in joined
        assert "1.5 GiB RAM" in joined

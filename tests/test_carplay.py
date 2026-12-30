"""CarPlay contract tests that do not need a real CarPlay display."""

from __future__ import annotations

import io
import json
import os
import socket
import struct
import threading
import zlib
from collections.abc import Callable
from dataclasses import replace
from http.client import HTTPConnection
from pathlib import Path
from subprocess import CompletedProcess

import pytest

from simbox._png import parse_and_validate_png_file
from simbox.carplay import hid as carplay_hid
from simbox.carplay.backends import (
    LinuxX86SimBackend,
    MacSimBackend,
    get_backend,
    list_backends,
    register_backend,
    select_backend,
)
from simbox.carplay.http import serve_carplay_http
from simbox.carplay.linux import (
    LinuxCarPlayInputs,
    accept_carplay_frame,
    dyld_insert_libraries,
    guest_spawn,
    guest_spawn_argv,
    holder_bind_argv,
    library_supports_carplay,
    linux_display_profile,
    missing_condition,
    mode_log_snapshot,
    require_scale2_mode,
    write_stark_config,
)
from simbox.carplay.mcp import call_tool, serve_carplay_mcp
from simbox.carplay.models import (
    AppProfile,
    BackendCapabilities,
    CarPlayDisplay,
    DisplayProfile,
    SessionRecord,
)
from simbox.carplay.profiles import (
    get_app_profile,
    get_display_profile,
    load_app_profiles,
    load_display_profiles,
)
from simbox.carplay.review import review_frame
from simbox.carplay.sessions import SessionManager
from simbox.cli.app import main
from simbox.errors import CarPlayError
from simbox.paths import SimboxPaths


@pytest.fixture
def paths(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SimboxPaths:
    home = tmp_path / "simbox-home"
    home.mkdir()
    monkeypatch.setenv("SIMBOX_HOME", str(home))
    return SimboxPaths.resolve(home)


def test_auto_backend_on_linux_is_x86sim(paths: SimboxPaths) -> None:
    del paths
    backend = select_backend("auto")
    assert backend.name == "linux-x86sim"
    caps = {item.name: item for item in list_backends()}
    assert caps["linux-x86sim"].can_attach_display is False
    assert caps["mac-sim"].available is False
    assert select_backend("mac-sim").name == "mac-sim"


def test_register_backend_extends_selection_without_rewriting_callers() -> None:
    class ProbeOnly:
        name = "probe-only"

        def probe(self) -> BackendCapabilities:
            return BackendCapabilities(self.name, True, False, False, False, "probe only")

        def target(self, udid: str) -> str:
            del udid
            return ""

        def detach(self, session: SessionRecord) -> None:
            del session

        def list_displays(self, session: SessionRecord) -> list[CarPlayDisplay]:
            del session
            return []

        def enable(
            self, session: SessionRecord, display: DisplayProfile, app: AppProfile
        ) -> CarPlayDisplay:
            del session, display, app
            raise CarPlayError("probe-only cannot attach a CarPlay display")

        def capture(self, session: SessionRecord, dest: Path) -> Path:
            del session, dest
            raise CarPlayError("probe-only cannot capture")

        def tap(self, session: SessionRecord, x: float, y: float) -> None:
            del session, x, y
            raise CarPlayError("probe-only cannot tap")

    register_backend(ProbeOnly())
    assert get_backend("probe-only").probe().reason == "probe only"
    with pytest.raises(CarPlayError, match="cannot attach"):
        get_backend("probe-only").enable(
            SessionRecord("a", "b", "probe-only", "charge-a-smile", "default", 18700, "/tmp", 0, 1),
            get_display_profile("default"),
            get_app_profile("charge-a-smile"),
        )


def test_display_and_app_profiles_load_from_config(paths: SimboxPaths) -> None:
    displays = load_display_profiles(paths)
    assert displays["default"].width == 800 and displays["default"].height == 480
    assert {(item.width, item.height) for item in displays.values()} >= {
        (800, 480),
        (748, 456),
        (768, 1024),
        (1920, 720),
    }
    apps = load_app_profiles(paths)
    assert apps["charge-a-smile"].bundle_id == "com.vibecoding.cas"

    display_dir = paths.home / "carplay" / "displays"
    app_dir = paths.home / "carplay" / "apps"
    display_dir.mkdir(parents=True)
    app_dir.mkdir(parents=True)
    (display_dir / "dash.toml").write_text(
        'id = "dash"\nwidth = 1280\nheight = 480\nscale = 2\nname = "Dash"\n',
        encoding="utf-8",
    )
    (app_dir / "second.toml").write_text(
        'id = "second-app"\nbundle_id = "com.example.second"\nname = "Second"\n',
        encoding="utf-8",
    )
    assert get_display_profile("dash", paths).width == 1280
    assert get_app_profile("second-app", paths).bundle_id == "com.example.second"


def test_sessions_are_isolated_and_cleaned_up(paths: SimboxPaths) -> None:
    manager = SessionManager(paths)
    first = manager.start()
    second = manager.start()
    assert first.session_id != second.session_id
    assert first.port != second.port
    assert first.workdir != second.workdir
    assert Path(first.workdir).is_dir() and Path(second.workdir).is_dir()
    assert first.lease_token != second.lease_token
    with pytest.raises(CarPlayError, match="lease token"):
        manager.get(first.session_id, lease_token=second.lease_token)
    manager.stop(first.session_id, lease_token=first.lease_token)
    assert not Path(first.workdir).exists()
    assert Path(second.workdir).is_dir()
    manager.stop(second.session_id, lease_token=second.lease_token)


def test_expired_lease_is_reaped(paths: SimboxPaths) -> None:
    now = {"t": 1000.0}

    def clock() -> float:
        return now["t"]

    manager = SessionManager(paths, clock=clock)
    record = manager.start(ttl_seconds=10)
    now["t"] = 1011.0
    with pytest.raises(CarPlayError, match="expired"):
        manager.get(record.session_id, lease_token=record.lease_token)
    assert not Path(record.workdir).exists()


def test_enable_and_screenshot_fail_without_a_carplay_display(
    paths: SimboxPaths, tmp_path: Path
) -> None:
    manager = SessionManager(paths)
    record = manager.start(backend="linux-x86sim")
    with pytest.raises(CarPlayError, match="cannot attach a CarPlay display"):
        manager.enable(record.session_id, lease_token=record.lease_token)
    dest = tmp_path / "carplay.png"
    with pytest.raises(CarPlayError, match="cannot capture"):
        manager.capture(record.session_id, dest, lease_token=record.lease_token)
    assert not dest.exists()
    linux = LinuxX86SimBackend()
    with pytest.raises(CarPlayError, match="cannot attach"):
        linux.enable(record, get_display_profile("default"), get_app_profile("charge-a-smile"))
    mac = MacSimBackend()
    with pytest.raises(CarPlayError, match="cannot attach"):
        mac.enable(record, get_display_profile("default"), get_app_profile("charge-a-smile"))
    manager.stop(record.session_id, lease_token=record.lease_token)


def _varied_png(path: Path, width: int, height: int) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    rows = bytearray()
    for y in range(height):
        rows.append(0)
        for x in range(width):
            rows.extend(((x * 3) % 256, (y * 5) % 256, (x + y) % 256))
    path.write_bytes(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(rows), 9))
        + chunk(b"IEND", b"")
    )


def test_linux_frame_checks_reject_phone_black_empty_and_flat_png(tmp_path: Path) -> None:
    phone = tmp_path / "phone.png"
    phone.write_bytes(_png_bytes(1179, 2556))
    with pytest.raises(CarPlayError, match="not the iOS 27 TVOut size"):
        accept_carplay_frame(phone, display_id="2")

    flat = tmp_path / "flat.png"
    flat.write_bytes(_png_bytes(720, 480))
    with pytest.raises(CarPlayError, match="no CarPlay content"):
        accept_carplay_frame(flat, display_id="2")

    black = tmp_path / "black.png"
    _varied_png(black, 720, 480)
    black.write_bytes(_solid_png(720, 480, 0, 0, 0))
    with pytest.raises(CarPlayError, match="black frame"):
        accept_carplay_frame(black, display_id="2")

    empty = tmp_path / "empty.png"
    empty.write_bytes(b"")
    with pytest.raises(CarPlayError, match="empty buffer"):
        accept_carplay_frame(empty, display_id="2")

    same = tmp_path / "same.png"
    _varied_png(same, 720, 480)
    with pytest.raises(CarPlayError, match="matches the phone screen"):
        accept_carplay_frame(same, display_id="2", phone_png=same)

    with pytest.raises(CarPlayError, match="display 2"):
        accept_carplay_frame(same, display_id="1")

    # A varied 720x480 fixture can pass the checker. It is not a live CarPlay frame.
    accept_carplay_frame(same, display_id="2", phone_png=phone)


def test_linux_start_path_names_the_missing_condition_and_keeps_scale_2(
    paths: SimboxPaths, tmp_path: Path
) -> None:
    del paths
    missing = missing_condition()
    assert missing is not None
    assert "x86sim" in missing or "condition" in missing
    chosen = linux_display_profile(get_display_profile("default"))
    assert (chosen.width, chosen.height, chosen.scale) == (720, 480, 2)
    data = tmp_path / "device"
    data.mkdir()
    plist = write_stark_config(data, get_display_profile("default"))
    text = plist.read_text(encoding="utf-8")
    assert "<integer>720</integer>" in text
    assert "<integer>480</integer>" in text
    assert "<real>2.0</real>" in text
    assert "SIMULATOR_MAINSCREEN_SCALE" not in text
    joined = dyld_insert_libraries(
        "libsimshim.dylib:libsimaudio.dylib", Path("/tmp/carplay-shim.dylib")
    )
    assert joined.startswith("libsimshim.dylib:libsimaudio.dylib:")
    assert joined.endswith("carplay-shim.dylib")
    with_fix = dyld_insert_libraries(
        joined,
        Path("/tmp/carplay-shim.dylib"),
        Path("/tmp/libscreenfix.dylib"),
    )
    assert with_fix.endswith("libscreenfix.dylib")
    source = Path("src/simbox/carplay/shim/screenfix.c").read_text(encoding="utf-8")
    assert "720" in source and "480" in source
    assert "150" in source and "100" in source
    assert "-lobjc -lSystem" in source
    assert "CRDisplayScaleInfo" in source
    assert "CARScreenInfo" in source
    assert "FBSDisplayMode" not in source


def test_guest_commands_use_spawn_and_holder_binds(tmp_path: Path) -> None:
    argv = guest_spawn_argv(
        Path("/usr/bin/x86sim"),
        "carplay-exp-272",
        ["launchctl", "print", "user/0/com.apple.CarPlayApp"],
    )
    assert argv[3] == "spawn"
    assert "raw" not in argv
    boot = guest_spawn_argv(
        Path("/usr/bin/x86sim"),
        "carplay-exp-272",
        [
            "launchctl",
            "bootstrap",
            "user/0",
            "/runtime/System/Library/LaunchDaemons/com.apple.carkitd.plist",
        ],
    )
    assert boot[3] == "spawn"
    assert "bootstrap" in boot
    assert "unload" not in boot
    assert "raw" not in boot
    bind = holder_bind_argv(42, tmp_path / "simfb", tmp_path / "SimFramebuffer")
    assert bind[:2] == ["nsenter", "--mount=/proc/42/ns/mnt"]
    assert "unshare" not in bind
    library = tmp_path / "simfb"
    library.write_bytes(b"stock framebuffer")
    assert library_supports_carplay(library) is not None
    library.write_bytes(b"PurpleTVOut and simfb-power-tvout")
    assert library_supports_carplay(library) is None


def test_silent_spawn_succeeds_and_stale_scale2_log_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def fake_run(cmd: list[str], **kwargs: object) -> object:
        del kwargs
        assert cmd[3] == "spawn"
        return CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr("simbox.carplay.linux.run_argv", fake_run)
    assert guest_spawn(Path("/usr/bin/x86sim"), "carplay-exp-272", ["/usr/bin/true"]) == ""
    with pytest.raises(CarPlayError, match="cannot attach") as silent:
        guest_spawn(
            Path("/usr/bin/x86sim"),
            "carplay-exp-272",
            ["launchctl", "getenv", "X86SIM_A64_DYLD_INSERT_LIBRARIES"],
            require_output=True,
        )
    assert silent.value.hint is not None and "no result" in silent.value.hint

    log = tmp_path / "mode.log"
    log.write_text("PurpleTVOut 360x240@2x\n", encoding="utf-8")
    before = mode_log_snapshot(log)
    inputs = LinuxCarPlayInputs(
        None,
        None,
        None,
        None,
        None,
        "carplay-exp-272",
        None,
        None,
        None,
        2,
        None,
        None,
        log,
        None,
        None,
    )
    with pytest.raises(CarPlayError, match="cannot attach") as stale:
        require_scale2_mode(inputs, before)
    assert stale.value.hint is not None and "scale 2" in stale.value.hint
    with log.open("a", encoding="utf-8") as handle:
        handle.write("unrelated line\n")
    with pytest.raises(CarPlayError, match="cannot attach"):
        require_scale2_mode(inputs, before)
    with log.open("a", encoding="utf-8") as handle:
        handle.write("PurpleTVOut 360x240@2x\n")
    require_scale2_mode(inputs, before)
    with log.open("a", encoding="utf-8") as handle:
        handle.write("PurpleTVOut 240x160@3x\n")
    with pytest.raises(CarPlayError, match="cannot attach"):
        require_scale2_mode(inputs, before)

    log.write_text("360x240@2x\n", encoding="utf-8")
    require_scale2_mode(inputs, before)
    before = mode_log_snapshot(log)
    log.rename(tmp_path / "mode.log.1")
    log.write_text("a rotated log that is longer than before\n", encoding="utf-8")
    with pytest.raises(CarPlayError, match="cannot attach"):
        require_scale2_mode(inputs, before)
    log.write_text("a rotated log\nPurpleTVOut 360x240@2x\n", encoding="utf-8")
    require_scale2_mode(inputs, before)

    older = tmp_path / "older-simfb"
    older.write_bytes(b"older TVOut library")
    source = tmp_path / "scale2.c"
    source.write_text(
        "if (disp_of(d)->type == 1) scale = 2;\nsimfb-power-tvout\n",
        encoding="utf-8",
    )
    mismatched = LinuxCarPlayInputs(
        None,
        older,
        None,
        None,
        None,
        "carplay-exp-272",
        None,
        None,
        None,
        2,
        None,
        None,
        None,
        source,
        None,
    )
    with pytest.raises(CarPlayError, match="cannot attach") as unbound:
        require_scale2_mode(mismatched, None)
    assert unbound.value.hint is not None and "digest" in unbound.value.hint


def _write_ring(path: Path, width: int, height: int, stride: int, pixel: bytes) -> None:
    header = bytearray(4096)
    slot_bytes = stride * height
    struct.pack_into("<8I", header, 0, 1, 1, 1, slot_bytes, width, height, stride, 0)
    struct.pack_into("<I", header, 40, 0)
    row = pixel * width + b"\xff" * (stride - width * 4)
    path.write_bytes(bytes(header) + row * height)


def test_linux_screenshot_stores_phone_frame_with_padded_stride(
    paths: SimboxPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    phone_ring = tmp_path / "phone.ring"
    car_ring = tmp_path / "phone-2.ring"
    _write_ring(phone_ring, 1206, 2, 4864, b"\x10\x20\x30\xff")
    rows = bytearray()
    for y in range(480):
        for x in range(720):
            rows.extend(((x * 3) % 256, (y * 5) % 256, (x + y) % 256, 255))
    header = bytearray(4096)
    struct.pack_into("<8I", header, 0, 1, 1, 1, 720 * 4 * 480, 720, 480, 720 * 4, 0)
    car_ring.write_bytes(bytes(header) + bytes(rows))

    inputs = LinuxCarPlayInputs(
        None,
        None,
        None,
        None,
        None,
        "carplay-exp-272",
        None,
        phone_ring,
        None,
        2,
        None,
        None,
        None,
        None,
        None,
    )
    monkeypatch.setattr("simbox.carplay.linux.require_ready", lambda **kwargs: inputs)
    manager = SessionManager(paths)
    record = manager.start(backend="linux-x86sim")
    dest = tmp_path / "shot.png"
    manager.capture(record.session_id, dest, lease_token=record.lease_token)
    phone = Path(record.workdir) / "phone.png"
    stored = Path(record.workdir) / "carplay.png"
    assert dest.is_file() and stored.is_file() and phone.is_file()
    parsed, _err = parse_and_validate_png_file(phone)
    assert parsed is not None
    assert (parsed.width, parsed.height) == (1206, 2)
    assert parsed.raw_pixels[1:4] == bytes((0x30, 0x20, 0x10))

    phone_ring.unlink()
    (Path(record.workdir) / "phone.png").unlink()
    dest2 = tmp_path / "shot2.png"
    manager.capture(record.session_id, dest2, lease_token=record.lease_token)
    assert dest2.is_file()
    assert not (Path(record.workdir) / "phone.png").exists()
    manager.stop(record.session_id, lease_token=record.lease_token)


def test_review_rejects_black_frame(tmp_path: Path) -> None:
    black = tmp_path / "carplay.png"
    black.write_bytes(_solid_png(720, 480, 0, 0, 0))
    report = review_frame(black)
    assert report["accepted"] is False
    assert report["black_frame"] is True


def test_mcp_status_requires_the_lease(paths: SimboxPaths) -> None:
    manager = SessionManager(paths)
    started = call_tool("carplay_start", {}, manager)
    payload = json.loads(started["content"][0]["text"])
    session_id = payload["session"]["session_id"]
    with pytest.raises(CarPlayError, match="lease"):
        call_tool("carplay_status", {"session_id": session_id, "lease": ""}, manager)
    ok = call_tool(
        "carplay_status",
        {"session_id": session_id, "lease": payload["session"]["lease_token"]},
        manager,
    )
    assert session_id in ok["content"][0]["text"]
    call_tool(
        "carplay_stop",
        {"session_id": session_id, "lease": payload["session"]["lease_token"]},
        manager,
    )


def test_cli_json_and_http_report_the_same_attach_failure(
    paths: SimboxPaths, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["carplay", "backends", "--json"]) == 0
    backends = json.loads(capsys.readouterr().out)
    assert any(
        item["name"] == "linux-x86sim" and item["can_attach_display"] is False for item in backends
    )

    assert main(["carplay", "start", "--json"]) == 0
    started = json.loads(capsys.readouterr().out)
    session_id = started["session_id"]
    token = started["lease_token"]
    assert main(["carplay", "enable", session_id, "--lease", token, "--json"]) == 1
    error = json.loads(capsys.readouterr().out)
    assert error["ok"] is False
    assert "CarPlay" in error["error"]

    server = serve_carplay_http(host="127.0.0.1", port=0, paths=paths)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        conn.request("GET", "/v1/health")
        health = json.loads(conn.getresponse().read().decode("utf-8"))
        assert health["ok"] is True
        for path in ("/", "/view"):
            conn.request("GET", path)
            response = conn.getresponse()
            body = response.read().decode("utf-8")
            assert response.status == 404
            assert "Phone and CarPlay" not in body
        conn.request(
            "POST",
            f"/v1/sessions/{session_id}/enable",
            body=b"{}",
            headers={"X-Simbox-Lease": token, "Content-Type": "application/json"},
        )
        response = conn.getresponse()
        payload = json.loads(response.read().decode("utf-8"))
        assert response.status == 400
        assert payload["ok"] is False
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert main(["carplay", "stop", session_id, "--lease", token]) == 0


def test_http_refuses_non_loopback_bind(paths: SimboxPaths) -> None:
    with pytest.raises(CarPlayError, match="loopback"):
        serve_carplay_http(host="0.0.0.0", port=8765, paths=paths)


def _solid_png(width: int, height: int, red: int, green: int, blue: int) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    pixel = bytes((red, green, blue))
    raw = b"".join(b"\x00" + (pixel * width) for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def _png_bytes(width: int = 800, height: int = 480) -> bytes:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    raw = b"".join(b"\x00" + (b"\x10\x20\x30" * width) for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )


def test_missing_and_wrong_lease_are_rejected_on_cli_and_http(
    paths: SimboxPaths, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    manager = SessionManager(paths)
    record = manager.start()
    listed = manager.list_sessions()
    assert listed[0].to_dict().get("lease_token") is None

    assert main(["carplay", "list", "--json"]) == 0
    listed_json = json.loads(capsys.readouterr().out)
    assert all("lease_token" not in item for item in listed_json)

    shot = tmp_path / "no-lease.png"
    missing_cmds = [
        ["carplay", "status", record.session_id, "--json"],
        ["carplay", "enable", record.session_id, "--json"],
        ["carplay", "screenshot", record.session_id, "-o", str(shot), "--json"],
        ["carplay", "tap", record.session_id, "10", "10", "--json"],
        ["carplay", "stop", record.session_id, "--json"],
    ]
    for cmd in missing_cmds:
        assert main(cmd) == 2
        capsys.readouterr()
    assert Path(record.workdir).is_dir()
    assert not shot.exists()

    wrong_cmds = [
        ["carplay", "status", record.session_id, "--lease", "deadbeef", "--json"],
        ["carplay", "enable", record.session_id, "--lease", "deadbeef", "--json"],
        [
            "carplay",
            "screenshot",
            record.session_id,
            "-o",
            str(shot),
            "--lease",
            "deadbeef",
            "--json",
        ],
        ["carplay", "tap", record.session_id, "10", "10", "--lease", "deadbeef", "--json"],
        ["carplay", "stop", record.session_id, "--lease", "deadbeef", "--json"],
    ]
    for cmd in wrong_cmds:
        assert main(cmd) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["ok"] is False
        assert "lease" in payload["error"].lower()
    assert Path(record.workdir).is_dir()
    assert manager.get(record.session_id, lease_token=record.lease_token).attached is False
    assert not shot.exists()

    server = serve_carplay_http(host="127.0.0.1", port=0, paths=paths)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        routes = [
            ("GET", f"/v1/sessions/{record.session_id}", None),
            ("POST", f"/v1/sessions/{record.session_id}/enable", b"{}"),
            ("POST", f"/v1/sessions/{record.session_id}/screenshot", b"{}"),
            ("POST", f"/v1/sessions/{record.session_id}/tap", b'{"x":1,"y":1}'),
            ("DELETE", f"/v1/sessions/{record.session_id}", None),
        ]
        for method, path, body in routes:
            conn.request(method, path, body=body, headers={"Content-Type": "application/json"})
            response = conn.getresponse()
            payload = json.loads(response.read().decode("utf-8"))
            assert response.status == 400
            assert payload["ok"] is False
            conn.request(
                method,
                path,
                body=body,
                headers={"Content-Type": "application/json", "X-Simbox-Lease": "deadbeef"},
            )
            response = conn.getresponse()
            payload = json.loads(response.read().decode("utf-8"))
            assert response.status == 400
            assert payload["ok"] is False
        conn.request("GET", "/v1/sessions")
        listed_http = json.loads(conn.getresponse().read().decode("utf-8"))
        assert all("lease_token" not in item for item in listed_http["sessions"])
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
    assert Path(record.workdir).is_dir()
    manager.stop(record.session_id, lease_token=record.lease_token)


def test_mac_sim_enable_and_capture_with_stubbed_simctl(
    paths: SimboxPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    udid = "4E1C3F29-6BB2-422E-8647-F0CA2774949A"
    connected = {"on": False}
    commands: list[list[str]] = []

    def fake_run(cmd: list[str], **kwargs: object) -> CompletedProcess[str]:
        del kwargs
        commands.append(list(cmd))
        if cmd[:3] == ["xcrun", "simctl", "io"] and cmd[-1] == "enumerate":
            if connected["on"]:
                stdout = (
                    "Connected Screens:\n"
                    "(1) LCD:\n"
                    "    Screen ID: 1\n"
                    "    Name: LCD\n"
                    "    Screen Type: Integrated\n"
                    "    Pixel Size: {1179, 2556}\n"
                    "(2) TVOut:\n"
                    "    Screen ID: 2\n"
                    "    Name: TVOut\n"
                    "    Screen Type: TVOut\n"
                    "    Pixel Size: {800, 480}\n"
                )
            else:
                stdout = (
                    "Connected Screens:\n"
                    "(1) LCD:\n"
                    "    Screen ID: 1\n"
                    "    Name: LCD\n"
                    "    Screen Type: Integrated\n"
                    "    Pixel Size: {1179, 2556}\n"
                    "Creatable Screens:\n"
                    "(2) TVOut:\n"
                    "    Screen ID: 2\n"
                    "    Name: TVOut\n"
                    "    Screen Type: TVOut\n"
                    "    Pixel Size: {720, 480}\n"
                )
            return CompletedProcess(cmd, 0, stdout, "")
        if "screenConfig" in cmd and "power" in cmd:
            connected["on"] = cmd[-1] == "on"
            return CompletedProcess(cmd, 0, "", "")
        if "screenshot" in cmd:
            Path(cmd[-1]).write_bytes(_png_bytes())
            return CompletedProcess(cmd, 0, "Wrote screenshot\n", "")
        if cmd[:4] == ["xcrun", "simctl", "list", "devices"]:
            payload = {
                "devices": {
                    "com.apple.CoreSimulator.SimRuntime.iOS-26-0": [
                        {"udid": udid, "name": "iPhone 17 Pro", "state": "Booted"}
                    ]
                }
            }
            return CompletedProcess(cmd, 0, json.dumps(payload), "")
        return CompletedProcess(cmd, 1, "", f"unexpected: {cmd}")

    monkeypatch.setattr("simbox.carplay.backends.platform.system", lambda: "Darwin")
    monkeypatch.setattr(
        "simbox.carplay.backends.shutil.which",
        lambda name: "/usr/bin/xcrun" if name in {"xcrun", "osascript"} else None,
    )
    monkeypatch.setattr("simbox.carplay.backends.run_argv", fake_run)
    monkeypatch.setattr("simbox.carplay.backends.time.sleep", lambda _seconds: None)

    manager = SessionManager(paths)
    record = manager.start(backend="mac-sim", udid=udid)
    attached = manager.enable(record.session_id, lease_token=record.lease_token)
    assert attached.attached is True
    dest = Path(record.workdir) / "carplay.png"
    written = manager.capture(record.session_id, dest, lease_token=record.lease_token)
    assert written == dest
    assert dest.is_file()
    assert dest.read_bytes().startswith(b"\x89PNG\r\n\x1a\n")
    assert any("screenConfig" in cmd for cmd in commands)
    assert any("screenshot" in cmd for cmd in commands)

    outside = paths.home / "custom.png"
    dest.unlink()
    manager.capture(record.session_id, outside, lease_token=record.lease_token)
    assert dest.read_bytes() == outside.read_bytes()
    with pytest.raises(CarPlayError, match="overwrite"):
        manager.capture(record.session_id, outside, lease_token=record.lease_token)
    manager.capture(record.session_id, dest, lease_token=record.lease_token)
    with pytest.raises(CarPlayError, match="already leased"):
        manager.start(backend="mac-sim", udid=udid.lower())

    manager.stop(record.session_id, lease_token=record.lease_token)
    assert connected["on"] is False
    # A display the user connected stays on when the session ends.
    connected["on"] = True
    borrowed = manager.start(backend="mac-sim", udid=udid)
    manager.enable(borrowed.session_id, lease_token=borrowed.lease_token)
    manager.stop(borrowed.session_id, lease_token=borrowed.lease_token)
    assert connected["on"] is True


_HID_GOLDEN = Path(__file__).parent / "data"


def _proven_hid_raw(name: str) -> str:
    return (_HID_GOLDEN / name).read_text(encoding="utf-8").strip()


def _lock_hid_bytes(raw_hex: str) -> str:
    """Keep every proven byte except the two digitizer timestamps."""
    raw = bytearray(bytes.fromhex(raw_hex))
    if len(raw) >= 0xB4:
        raw[0x0C:0x14] = b"\x00" * 8
        raw[0xAC:0xB4] = b"\x00" * 8
    return raw.hex()


_PROVEN_TAP_X = 0.257 * 720
_PROVEN_TAP_Y = 0.583 * 480


def _serve_simhid(sock_path: Path, received: list[str], ready: threading.Event) -> None:
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(str(sock_path))
    server.listen(1)
    ready.set()
    conn, _addr = server.accept()
    with conn:
        buf = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                text = line.decode("ascii")
                received.append(text)
                if text == "ping":
                    conn.sendall(b"pong hid=1\n")
    server.close()


def _ready_linux_inputs(tmp_path: Path, screen_fix: Path | None) -> LinuxCarPlayInputs:
    simfb = tmp_path / "simfb.dylib"
    simfb.write_bytes(b"PurpleTVOut and simfb-power-tvout")
    shim = tmp_path / "carplay-shim.dylib"
    shim.write_bytes(b"shim")
    cache = tmp_path / "cache-copy"
    cache.write_bytes(b"cache")
    installed = tmp_path / "installed-cache"
    installed.write_bytes(b"installed")
    data = tmp_path / "device-data"
    data.mkdir()
    ring = tmp_path / "phone.ring"
    ring.write_bytes(b"ring")
    power = tmp_path / "power"
    power.mkdir()
    runtime = tmp_path / "runtime"
    runtime.mkdir()
    return LinuxCarPlayInputs(
        Path("/usr/bin/x86sim"),
        simfb,
        shim,
        cache,
        installed,
        "carplay-exp-272",
        data,
        ring,
        power,
        2,
        42,
        tmp_path / "SimFramebuffer",
        tmp_path / "mode.log",
        None,
        runtime,
        screen_fix,
    )


def test_carplay_hid_messages_match_proven_bytes() -> None:
    created = carplay_hid.create_carplay_service_message()
    down = carplay_hid.digitizer_message(_PROVEN_TAP_X, _PROVEN_TAP_Y, down=True, timestamp_ns=0)
    up = carplay_hid.digitizer_message(_PROVEN_TAP_X, _PROVEN_TAP_Y, down=False, timestamp_ns=0)
    proven_create = _proven_hid_raw("carplay-hid-create.hex")
    proven_down = _proven_hid_raw("carplay-hid-down.hex")
    proven_up = _proven_hid_raw("carplay-hid-up.hex")
    assert created[0x18:].hex() == proven_create
    assert _lock_hid_bytes(down[0x18:].hex()) == _lock_hid_bytes(proven_down)
    assert _lock_hid_bytes(up[0x18:].hex()) == _lock_hid_bytes(proven_up)
    create_bytes = bytes.fromhex(proven_create)
    down_bytes = bytes.fromhex(proven_down)
    up_bytes = bytes.fromhex(proven_up)
    assert struct.unpack_from("<I", create_bytes, 0x18)[0] == 7
    assert struct.unpack_from("<I", create_bytes, 0x28)[0] == 1
    assert create_bytes[0x2C] == 1
    assert struct.unpack_from("<I", down_bytes, 0x20)[0] == 3
    assert struct.unpack_from("<I", down_bytes, 0xC0)[0] == 3
    assert struct.unpack_from("<I", up_bytes, 0x20)[0] == 3
    assert struct.unpack_from("<I", up_bytes, 0xC0)[0] == 3
    assert struct.unpack_from("<I", down_bytes, 0x54)[0] == 1
    assert struct.unpack_from("<I", up_bytes, 0x54)[0] == 1


def test_cli_carplay_tap_with_lease_sends_proven_hid_bytes(
    paths: SimboxPaths,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    carplay_hid._created_sockets.clear()
    data_dir = tmp_path / "device-data"
    data_dir.mkdir()
    sock_path = data_dir / "simhid.sock"
    received: list[str] = []
    ready = threading.Event()
    thread = threading.Thread(target=_serve_simhid, args=(sock_path, received, ready), daemon=True)
    thread.start()
    assert ready.wait(timeout=2)
    monkeypatch.setenv("SIMBOX_CARPLAY_DATA", str(data_dir))
    monkeypatch.setattr("simbox.carplay.hid.time.sleep", lambda _seconds: None)
    monkeypatch.setattr("simbox.carplay.hid.time.time_ns", lambda: 0)

    manager = SessionManager(paths)
    record = manager.start(backend="linux-x86sim")
    tap_x = f"{_PROVEN_TAP_X}"
    tap_y = f"{_PROVEN_TAP_Y}"
    assert main(["carplay", "tap", record.session_id, tap_x, tap_y, "--json"]) == 2
    capsys.readouterr()
    assert received == []
    assert (
        main(
            [
                "carplay",
                "tap",
                record.session_id,
                tap_x,
                tap_y,
                "--lease",
                "deadbeef",
                "--json",
            ]
        )
        == 1
    )
    wrong = json.loads(capsys.readouterr().out)
    assert wrong["ok"] is False
    assert "lease" in wrong["error"].lower()
    assert received == []

    assert (
        main(
            [
                "carplay",
                "tap",
                record.session_id,
                tap_x,
                tap_y,
                "--lease",
                record.lease_token,
            ]
        )
        == 0
    )
    capsys.readouterr()
    thread.join(timeout=2)
    assert received[0] == "ping"
    assert received[1] == "raw " + _proven_hid_raw("carplay-hid-create.hex")
    assert _lock_hid_bytes(received[2].removeprefix("raw ")) == _lock_hid_bytes(
        _proven_hid_raw("carplay-hid-down.hex")
    )
    assert _lock_hid_bytes(received[3].removeprefix("raw ")) == _lock_hid_bytes(
        _proven_hid_raw("carplay-hid-up.hex")
    )
    manager.stop(record.session_id, lease_token=record.lease_token)


def test_screen_fix_appends_when_present_and_fails_when_missing_or_spaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SIMBOX_CARPLAY_POWER_REBUILT", "1")
    library = tmp_path / "libscreenfix.dylib"
    library.write_bytes(b"screenfix")
    shim = tmp_path / "carplay-shim.dylib"
    shim.write_bytes(b"shim")
    joined = dyld_insert_libraries(
        "libsimshim.dylib:libsimaudio.dylib",
        shim,
        library,
    )
    assert joined == f"libsimshim.dylib:libsimaudio.dylib:{shim}:{library}"

    monkeypatch.setenv("SIMBOX_CARPLAY_SCREEN_FIX", str(library))
    present = _ready_linux_inputs(tmp_path, library)
    assert missing_condition(present) is None

    missing = tmp_path / "missing-screenfix.dylib"
    monkeypatch.setenv("SIMBOX_CARPLAY_SCREEN_FIX", str(missing))
    missing_root = tmp_path / "missing-case"
    missing_root.mkdir()
    absent = _ready_linux_inputs(missing_root, None)
    gap = missing_condition(absent)
    assert gap is not None and "missing" in gap

    spaced = tmp_path / "lib screenfix.dylib"
    spaced.write_bytes(b"screenfix")
    monkeypatch.setenv("SIMBOX_CARPLAY_SCREEN_FIX", str(spaced))
    spaced_root = tmp_path / "spaced-case"
    spaced_root.mkdir()
    spaced_inputs = _ready_linux_inputs(spaced_root, spaced)
    spaced_gap = missing_condition(spaced_inputs)
    assert spaced_gap is not None and "whitespace" in spaced_gap


@pytest.mark.parametrize("existing", ["", ":", " "])
def test_empty_insert_list_keeps_the_required_libraries(existing: str) -> None:
    joined = dyld_insert_libraries(existing, Path("/tmp/shim.dylib"))
    assert joined == "libsimshim.dylib:libsimaudio.dylib:/tmp/shim.dylib"
    assert dyld_insert_libraries("/opt/own.dylib", Path("/tmp/shim.dylib")) == (
        "/opt/own.dylib:/tmp/shim.dylib"
    )


@pytest.mark.parametrize("color_type", [2, 6])
@pytest.mark.parametrize("filter_type", [1, 2])
def test_frame_check_decodes_png_filters(tmp_path: Path, filter_type: int, color_type: int) -> None:
    def chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    channels = 3 if color_type == 2 else 4
    stride = 720 * channels
    prev = bytes(stride)
    rows = bytearray()
    for y in range(480):
        row = bytes(((i // channels) * 3 + y * 5 + i % channels) % 256 for i in range(stride))
        left = bytes(channels) + row[:-channels]
        base = left if filter_type == 1 else prev
        rows.append(filter_type)
        rows.extend((value - other) & 0xFF for value, other in zip(row, base, strict=True))
        prev = row
    path = tmp_path / "filtered.png"
    path.write_bytes(
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", struct.pack(">IIBBBBB", 720, 480, 8, color_type, 0, 0, 0))
        + chunk(b"IDAT", zlib.compress(bytes(rows)))
        + chunk(b"IEND", b"")
    )
    accept_carplay_frame(path, display_id="2")


def test_mcp_server_survives_malformed_requests(
    paths: SimboxPaths, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    lines = [
        "{",
        "[]",
        '{"id":1,"method":"tools/call","params":[1]}',
        '{"id":2,"method":"tools/call","params":{"name":"carplay_start","arguments":[1]}}',
        '{"id":3,"method":"tools/list"}',
    ]
    monkeypatch.setattr("sys.stdin", io.StringIO("\n".join(lines) + "\n"))
    serve_carplay_mcp(paths)
    replies = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert [item.get("error", {}).get("code") for item in replies] == [
        -32700,
        -32600,
        -32602,
        -32602,
        None,
    ]
    assert [item["id"] for item in replies] == [None, None, 1, 2, 3]
    schemas = {item["name"]: item["inputSchema"] for item in replies[4]["result"]["tools"]}
    assert {"x", "y"} <= set(schemas["carplay_tap"]["required"])
    assert "udid" in schemas["carplay_start"]["properties"]


def test_mcp_start_keeps_the_udid_and_tap_needs_both_coordinates(
    paths: SimboxPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    taps: list[tuple[float, float]] = []
    monkeypatch.setattr(
        "simbox.carplay.backends.tap_linux_carplay", lambda x, y: taps.append((x, y))
    )
    manager = SessionManager(paths)
    started = call_tool("carplay_start", {"udid": "ABC"}, manager)
    session = json.loads(started["content"][0]["text"])["session"]
    assert session["udid"] == "ABC"
    leased = {"session_id": session["session_id"], "lease": session["lease_token"]}
    for bad in ({}, {"x": 1}, {"y": 1}, {"x": None, "y": 1}, {"x": True, "y": 1}):
        with pytest.raises(CarPlayError, match=r"^[xy] "):
            call_tool("carplay_tap", {**leased, **bad}, manager)
    assert taps == []
    call_tool("carplay_tap", {**leased, "x": 0, "y": 0}, manager)
    assert taps == [(0.0, 0.0)]


def test_http_rejects_bad_fields_with_json_errors(paths: SimboxPaths) -> None:
    record = SessionManager(paths).start()
    server = serve_carplay_http(host="127.0.0.1", port=0, paths=paths)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    tap = f"/v1/sessions/{record.session_id}/tap"
    try:
        conn = HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
        for path, body in (
            (tap, "{}"),
            (tap, '{"x":null,"y":1}'),
            (tap, '{"x":1}'),
            ("/v1/sessions", '{"ttl_seconds":null}'),
            ("/v1/sessions", '{"ttl_seconds":"60"}'),
            ("/v1/sessions", '{"app":null}'),
        ):
            conn.request("POST", path, body=body, headers={"X-Simbox-Lease": record.lease_token})
            response = conn.getresponse()
            assert response.status == 400
            assert json.loads(response.read())["ok"] is False
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_http_serves_ipv6_loopback(paths: SimboxPaths) -> None:
    try:
        with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as probe:
            probe.bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 loopback is unavailable")
    server = serve_carplay_http(host="::1", port=0, paths=paths)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        conn = HTTPConnection("::1", server.server_address[1], timeout=5)
        conn.request("GET", "/v1/health")
        assert conn.getresponse().status == 200
        conn.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


class _FakeHost:
    """Answer the x86sim, nsenter, and launchctl commands that enable and detach run."""

    def __init__(self) -> None:
        self.running = True
        self.mounts: list[str] = []
        self.fail: str = ""
        self.on_start: Callable[[], None] = lambda: None

    def run(self, cmd: list[str], **kwargs: object) -> CompletedProcess[str]:
        del kwargs
        if self.fail and self.fail in cmd:
            return CompletedProcess(cmd, 1, "", "forced failure")
        if "mount" in cmd:
            self.mounts.append(cmd[-1])
        elif "umount" in cmd:
            if cmd[-1] not in self.mounts:
                return CompletedProcess(cmd, 32, "", f"umount: {cmd[-1]}: not mounted.")
            self.mounts.remove(cmd[-1])
        elif "list" in cmd:
            state = "running" if self.running else "stopped"
            phones = {"phones": [{"name": "carplay-exp-272", "state": state}]}
            return CompletedProcess(cmd, 0, json.dumps(phones), "")
        elif "stop" in cmd:
            self.running = False
        elif "start" in cmd:
            self.running = True
            self.on_start()
        elif "getenv" in cmd:
            return CompletedProcess(cmd, 0, os.environ["X86SIM_A64_DYLD_INSERT_LIBRARIES"], "")
        elif "print" in cmd:
            return CompletedProcess(cmd, 0, "state = running", "")
        return CompletedProcess(cmd, 0, "", "")


@pytest.fixture
def linux_host(
    paths: SimboxPaths, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[_FakeHost, LinuxCarPlayInputs]:
    del paths
    host = _FakeHost()
    inputs = replace(_ready_linux_inputs(tmp_path, None), holder_pid=os.getpid())
    monkeypatch.setenv("SIMBOX_CARPLAY_DEVICE", "carplay-exp-272")
    monkeypatch.setenv("X86SIM_A64_DYLD_INSERT_LIBRARIES", "")
    monkeypatch.setattr("simbox.carplay.linux.require_ready", lambda **kwargs: inputs)
    monkeypatch.setattr("simbox.carplay.linux.binary_is_scale2", lambda path: True)
    monkeypatch.setattr("simbox.carplay.linux.run_argv", host.run)
    return host, inputs


def _assert_detached(host: _FakeHost, inputs: LinuxCarPlayInputs) -> None:
    assert inputs.power_dir is not None and inputs.data_dir is not None
    assert host.running is False
    assert host.mounts == []
    assert list(inputs.power_dir.iterdir()) == []
    assert not list(inputs.data_dir.rglob("*.plist"))


def test_linux_device_has_one_lease_and_stop_detaches_it(
    paths: SimboxPaths,
    linux_host: tuple[_FakeHost, LinuxCarPlayInputs],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host, inputs = linux_host
    manager = SessionManager(paths)
    record = manager.start(backend="linux-x86sim")
    with pytest.raises(CarPlayError, match="already leased"):
        manager.start(backend="linux-x86sim")
    carplay_hid._created_sockets.add("stale")
    assert manager.enable(record.session_id, lease_token=record.lease_token).attached is True
    assert carplay_hid._created_sockets == set()
    assert "libsimshim.dylib" in os.environ["X86SIM_A64_DYLD_INSERT_LIBRARIES"]
    manager.enable(record.session_id, lease_token=record.lease_token)
    assert len(host.mounts) == 2

    monkeypatch.setenv("SIMBOX_CARPLAY_DEVICE", "another-device")
    with pytest.raises(CarPlayError, match="is configured now"):
        manager.tap(record.session_id, 1, 1, lease_token=record.lease_token)
    # Detach uses the recorded device, not the one configured now.
    manager.stop(record.session_id, lease_token=record.lease_token)
    _assert_detached(host, inputs)
    assert not Path(record.workdir).exists()
    assert not list((paths.home / "carplay" / "locks").iterdir())


def test_stop_without_enable_leaves_the_device_running(
    paths: SimboxPaths, linux_host: tuple[_FakeHost, LinuxCarPlayInputs]
) -> None:
    host, _inputs = linux_host
    manager = SessionManager(paths)
    record = manager.start(backend="linux-x86sim")
    manager.stop(record.session_id, lease_token=record.lease_token)
    assert host.running is True


def test_failed_bind_is_not_unmounted_later(
    paths: SimboxPaths, linux_host: tuple[_FakeHost, LinuxCarPlayInputs]
) -> None:
    host, inputs = linux_host
    manager = SessionManager(paths)
    record = manager.start(backend="linux-x86sim")
    host.mounts = [str(inputs.simfb_target)]
    host.fail = "mount"
    with pytest.raises(CarPlayError, match="cannot attach"):
        manager.enable(record.session_id, lease_token=record.lease_token)
    host.fail = ""
    manager.stop(record.session_id, lease_token=record.lease_token)
    assert host.mounts == [str(inputs.simfb_target)]


def test_failed_detach_keeps_the_session_for_a_retry(
    paths: SimboxPaths, linux_host: tuple[_FakeHost, LinuxCarPlayInputs]
) -> None:
    host, inputs = linux_host
    now = {"t": 1000.0}
    manager = SessionManager(paths, clock=lambda: now["t"])
    record = manager.start(backend="linux-x86sim", ttl_seconds=10)
    manager.enable(record.session_id, lease_token=record.lease_token)
    host.fail = "umount"
    with pytest.raises(CarPlayError, match="cannot detach"):
        manager.stop(record.session_id, lease_token=record.lease_token)
    assert manager.get(record.session_id, lease_token=record.lease_token).attached is True

    now["t"] = 1011.0
    assert manager.list_sessions() == []
    with pytest.raises(CarPlayError, match="already leased") as blocked:
        manager.start(backend="linux-x86sim")
    assert blocked.value.hint is not None and "could not be detached" in blocked.value.hint
    host.fail = ""
    manager.start(backend="linux-x86sim")
    _assert_detached(host, inputs)


def test_expiry_during_enable_detaches_the_display(
    paths: SimboxPaths, linux_host: tuple[_FakeHost, LinuxCarPlayInputs]
) -> None:
    host, inputs = linux_host
    now = {"t": 1000.0}
    manager = SessionManager(paths, clock=lambda: now["t"])
    record = manager.start(backend="linux-x86sim", ttl_seconds=10)

    def expire() -> None:
        now["t"] = 1011.0
        assert manager.list_sessions() == []
        assert Path(record.workdir).is_dir()

    host.on_start = expire
    with pytest.raises(CarPlayError, match="expired during enable"):
        manager.enable(record.session_id, lease_token=record.lease_token)
    _assert_detached(host, inputs)
    assert not Path(record.workdir).exists()


def test_stop_waits_for_a_running_enable(
    paths: SimboxPaths, linux_host: tuple[_FakeHost, LinuxCarPlayInputs]
) -> None:
    host, inputs = linux_host
    manager = SessionManager(paths)
    record = manager.start(backend="linux-x86sim")
    stopper = threading.Thread(
        target=lambda: manager.stop(record.session_id, lease_token=record.lease_token)
    )

    def stop_meanwhile() -> None:
        stopper.start()
        stopper.join(timeout=0.2)
        assert stopper.is_alive()

    host.on_start = stop_meanwhile
    manager.enable(record.session_id, lease_token=record.lease_token)
    stopper.join(timeout=5)
    assert not stopper.is_alive()
    _assert_detached(host, inputs)


def test_start_without_a_free_port_leaves_no_workdir(
    paths: SimboxPaths, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("simbox.carplay.sessions._PORT_END", 18699)
    with pytest.raises(CarPlayError, match="No free CarPlay session port"):
        SessionManager(paths).start()
    assert not (paths.home / "carplay" / "sessions").exists()


@pytest.mark.parametrize("output", ["not json", "[]"])
def test_mac_reports_an_invalid_device_list(monkeypatch: pytest.MonkeyPatch, output: str) -> None:
    backend = MacSimBackend()
    monkeypatch.setattr(backend, "_simctl", lambda args: output)
    with pytest.raises(CarPlayError, match="device list is invalid"):
        backend._find_device("00000000-0000-0000-0000-000000000000")

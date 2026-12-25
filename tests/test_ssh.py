from __future__ import annotations

import contextlib
import fcntl
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from _iphone_helpers import (
    SAMPLE_UDID,
    _completed,
    _completed_bytes,
)

from simbox.errors import SshError
from simbox.iphone import (
    _SIMCTL_LIST_TIMEOUT,
    GuestSshClient,
    IphoneBridge,
    SshConfig,
    close_ssh_masters_for_port,
    render_ssh_config_entry,
)
from simbox.ssh.mux import (
    CONTROL_SOCKET_PATH_LIMIT,
    close_or_unlink_control_socket,
    ensure_control_dir,
    ssh_host_tag,
)


class TestSshConfigAndArgvSafety:
    def test_build_ssh_and_scp_argv_including_identities_only_and_devnull_config(
        self, tmp_path: Path
    ) -> None:
        key = tmp_path / "id_ed25519"
        kh = tmp_path / "known_hosts"
        cfg = SshConfig(
            host="127.0.0.1",
            port=2222,
            user="simbox",
            identity_file=key,
            known_hosts_file=kh,
            connect_timeout=15,
        )
        client = GuestSshClient(cfg)

        ssh_argv = client.build_ssh_argv("uname -a")
        ctrl_path = client.control_path
        assert ctrl_path is not None
        assert len(os.fsencode(ctrl_path)) < CONTROL_SOCKET_PATH_LIMIT
        assert ssh_argv == [
            "ssh",
            "-F",
            "/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=15",
            "-o",
            "StrictHostKeyChecking=accept-new",
            "-o",
            f'UserKnownHostsFile="{kh}"',
            "-o",
            "LogLevel=ERROR",
            "-o",
            "ControlMaster=auto",
            "-o",
            f'ControlPath="{ctrl_path}"',
            "-o",
            "ControlPersist=300",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "IdentitiesOnly=yes",
            "-i",
            str(key),
            "-p",
            "2222",
            "--",
            "simbox@127.0.0.1",
            "uname -a",
        ]

        # multiplex=False omits ControlMaster / ControlPath / ControlPersist / ServerAlive options.
        no_mux_cfg = SshConfig(
            host="127.0.0.1",
            port=2222,
            user="simbox",
            identity_file=key,
            known_hosts_file=kh,
            connect_timeout=15,
            multiplex=False,
        )
        no_mux_client = GuestSshClient(no_mux_cfg)
        assert no_mux_client.control_path is None
        no_mux_argv = no_mux_client.build_ssh_argv("uname -a")
        assert "ControlMaster=auto" not in no_mux_argv
        assert not any(tok.startswith("ControlPath=") for tok in no_mux_argv)
        assert not any(tok.startswith("ControlPersist=") for tok in no_mux_argv)

        local_app = tmp_path / "Demo.app"
        local_app.mkdir()
        scp_up = client.build_scp_to_guest_argv(local_app, "/tmp/demo", recursive=True)
        assert scp_up[0] == "scp"
        assert "-F" in scp_up and "/dev/null" in scp_up
        assert "IdentitiesOnly=yes" in scp_up
        assert "-P" in scp_up and "2222" in scp_up
        assert "-r" in scp_up
        sep = scp_up.index("--")
        assert scp_up[sep + 1 :] == [str(local_app.resolve()), "simbox@127.0.0.1:/tmp/demo"]

        scp_down = client.build_scp_from_guest_argv("/tmp/shot.png", tmp_path / "out.png")
        sep_down = scp_down.index("--")
        assert scp_down[sep_down + 1 :] == [
            "simbox@127.0.0.1:/tmp/shot.png",
            str((tmp_path / "out.png").resolve()),
        ]

    def test_ipv6_hosts_are_bracketed_in_scp_argv(self, tmp_path: Path) -> None:
        cfg = SshConfig(host="::1", port=2222, user="simbox", known_hosts_file=tmp_path / "kh")
        client = GuestSshClient(cfg)
        local_file = tmp_path / "a.txt"
        local_file.write_text("hi", encoding="utf-8")

        ssh_argv = client.build_ssh_argv("true")
        assert ssh_argv[-2] == "simbox@::1"

        up = client.build_scp_to_guest_argv(local_file, "/tmp/a.txt")
        assert up[-1] == "simbox@[::1]:/tmp/a.txt"

        down = client.build_scp_from_guest_argv("/tmp/a.txt", tmp_path / "out.txt")
        assert down[-2] == "simbox@[::1]:/tmp/a.txt"

    @pytest.mark.parametrize(
        "bad_host",
        ["-oProxyCommand=id", "--evil", "127.0.0.1 -p 22", "user@host", "host/path", ""],
    )
    def test_rejects_option_injection_in_host(self, bad_host: str) -> None:
        with pytest.raises(SshError, match="Invalid SSH host"):
            SshConfig(host=bad_host)

    @pytest.mark.parametrize(
        "bad_user",
        ["-oProxyCommand=id", "Admin", "bad user", "user;id", "", "0digit"],
    )
    def test_rejects_invalid_user(self, bad_user: str) -> None:
        with pytest.raises(SshError, match="Invalid SSH username"):
            SshConfig(user=bad_user)

    @pytest.mark.parametrize("bad_port", [0, -1, 65536, True])
    def test_rejects_invalid_port(self, bad_port: int) -> None:
        with pytest.raises(SshError, match="SSH port"):
            SshConfig(port=bad_port)

    def test_rejects_unsafe_remote_local_and_ssh_config_paths(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path("-oProxyCommand=id"))
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path('/tmp/bad"key'))
        with pytest.raises(SshError, match="Invalid known_hosts_file"):
            SshConfig(known_hosts_file=Path("/tmp/%h/known_hosts"))
        with pytest.raises(SshError, match="Invalid known_hosts_file"):
            SshConfig(known_hosts_file=Path("/tmp/${HOME}/known_hosts"))
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path("/tmp/${USER}_key"))

        # Validation must run AFTER expanduser() too (including default SIMBOX_HOME/known_hosts!).
        monkeypatch.setenv("HOME", "/tmp/evil\nProxyCommand id")
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path("~/.ssh/id_ed25519"))

        monkeypatch.setenv("HOME", "/tmp/${HOME}/dir")
        with pytest.raises(SshError, match="Invalid identity_file"):
            SshConfig(identity_file=Path("~/.ssh/id_ed25519"))

        monkeypatch.setenv("SIMBOX_HOME", '/tmp/bad"simbox')
        client_bad_default = GuestSshClient(SshConfig())
        with pytest.raises(SshError, match="Invalid known_hosts_file"):
            _ = client_bad_default.known_hosts_path
        with pytest.raises(SshError, match="Invalid known_hosts_file"):
            render_ssh_config_entry("ios27", SshConfig())

        monkeypatch.delenv("SIMBOX_HOME", raising=False)
        monkeypatch.setenv("HOME", str(tmp_path))

        client = GuestSshClient(SshConfig(known_hosts_file=tmp_path / "kh"))
        with pytest.raises(SshError, match="Invalid remote path"):
            client.build_scp_from_guest_argv("/tmp/a;rm -rf /", tmp_path / "out.png")
        with pytest.raises(SshError, match="Invalid remote path"):
            client.build_scp_from_guest_argv("-evil", tmp_path / "out.png")
        # NUL validated BEFORE Path.resolve() (must raise SshError, not raw ValueError).
        with pytest.raises(SshError, match="Invalid local path"):
            client.build_scp_to_guest_argv(Path("/tmp/bad\x00file"), "/tmp/ok")
        with pytest.raises(SshError, match="Invalid local path"):
            client.build_scp_from_guest_argv("/tmp/ok", Path("/tmp/bad\x00file"))

    def test_spaces_apostrophes_and_backslashes_in_ssh_paths_are_quoted_cleanly(
        self, tmp_path: Path
    ) -> None:
        special = tmp_path / "O'Brien dir"
        special.mkdir()
        kh = special / "known hosts"
        key = special / "my's key"
        cfg = SshConfig(identity_file=key, known_hosts_file=kh)
        client = GuestSshClient(cfg)

        ssh_argv = client.build_ssh_argv("true")
        assert f'UserKnownHostsFile="{kh}"' in ssh_argv
        # Direct -i argv value remains unquoted as a separate argv token.
        i_idx = ssh_argv.index("-i")
        assert ssh_argv[i_idx + 1] == str(key)

        stanza = render_ssh_config_entry("ios27", cfg)
        assert f'    UserKnownHostsFile "{kh}"' in stanza
        assert f'    IdentityFile "{key}"' in stanza
        assert "    IdentitiesOnly yes" in stanza

        # Backslashes are escaped inside double quotes for SSH config serialization.
        bs_kh = Path(r"/tmp/a\b/known_hosts")
        bs_cfg = SshConfig(known_hosts_file=bs_kh)
        bs_stanza = render_ssh_config_entry("ios27", bs_cfg)
        assert r'    UserKnownHostsFile "/tmp/a\\b/known_hosts"' in bs_stanza

    def test_known_hosts_mkdir_oserror_raises_path_specific_ssh_error(self, tmp_path: Path) -> None:
        blocker = tmp_path / "not_a_dir"
        blocker.write_text("file", encoding="utf-8")
        bad_kh = blocker / "sub" / "known_hosts"
        client = GuestSshClient(SshConfig(known_hosts_file=bad_kh))

        with pytest.raises(
            SshError, match=f"Failed to create known_hosts directory .*{blocker.name}"
        ):
            client.run("true")

        with pytest.raises(
            SshError, match=f"Failed to create known_hosts directory .*{blocker.name}"
        ):
            client.wait_ready(timeout_seconds=1.0, poll_interval=0.0)

    def test_wait_ready_retries_times_out_and_respects_subsecond_budget(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(SshConfig(known_hosts_file=tmp_path / "kh", connect_timeout=10))
        attempts = {"n": 0}

        def flaky_run(
            _cmd: str, *, timeout: float = 60.0, retry_on_stale_mux: bool = False
        ) -> subprocess.CompletedProcess[str]:
            assert retry_on_stale_mux is True
            attempts["n"] += 1
            if attempts["n"] < 3:
                raise SshError("connection refused")
            return _completed()

        with patch.object(client, "run", side_effect=flaky_run):
            assert client.wait_ready(timeout_seconds=5.0, poll_interval=0.0) is True
        assert attempts["n"] == 3

        seen_timeouts: list[float] = []

        def record_timeout(
            _cmd: str, *, timeout: float = 60.0, retry_on_stale_mux: bool = False
        ) -> subprocess.CompletedProcess[str]:
            assert retry_on_stale_mux is True
            seen_timeouts.append(timeout)
            raise SshError("down")

        with patch.object(client, "run", side_effect=record_timeout):
            assert client.wait_ready(timeout_seconds=0.08, poll_interval=0.01) is False
        assert seen_timeouts
        assert all(0.0 < t <= 0.08 for t in seen_timeouts)

    def test_huge_integer_timeout_raises_ssh_error_not_overflow_error(self, tmp_path: Path) -> None:
        client = GuestSshClient(
            SshConfig(port=2247, known_hosts_file=tmp_path / "kh", multiplex=False)
        )
        for huge in (10**400, -(10**400), 10**5000, -(10**5000)):
            with pytest.raises(SshError, match="finite number > 0"):
                client.run("true", timeout=huge)
            with pytest.raises(SshError, match="finite number > 0"):
                client.run_bytes("true", timeout=huge)
            with pytest.raises(SshError, match="finite number > 0"):
                client.run_stream_stdin("true", lambda _fh: None, timeout=huge)
            with pytest.raises(SshError, match="finite number > 0"):
                client.run_stdout_to_file(
                    "true", tmp_path / "out.bin", max_bytes=1024, timeout=huge
                )
            with pytest.raises(SshError, match="finite number > 0"):
                client.wait_ready(timeout_seconds=huge, poll_interval=0.0)
            with pytest.raises(SshError, match="finite number >= 0"):
                client.wait_ready(timeout_seconds=1.0, poll_interval=huge)
            with pytest.raises(SshError, match="finite number > 0"):
                client.close_master(timeout=huge)
            with pytest.raises(SshError, match="finite number > 0"):
                close_ssh_masters_for_port(2247, timeout=huge)

        # Positive ints and subsecond floats remain valid.
        with patch("subprocess.run", return_value=_completed(stdout="ok\n")):
            assert client.run("true", timeout=5).stdout == "ok\n"
            assert client.run("true", timeout=0.25).stdout == "ok\n"

    def test_relative_credential_paths_normalize_to_absolute_for_control_path_scoping(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dir_a = tmp_path / "env_a"
        dir_b = tmp_path / "env_b"
        dir_c = tmp_path / "env_c"
        dir_a.mkdir()
        dir_b.mkdir()
        dir_c.mkdir()

        monkeypatch.chdir(dir_a)
        client_a = GuestSshClient(
            SshConfig(
                port=2248,
                identity_file=Path("id_ed25519"),
                known_hosts_file=Path("known_hosts"),
            )
        )

        monkeypatch.chdir(dir_b)
        client_b = GuestSshClient(
            SshConfig(
                port=2248,
                identity_file=Path("id_ed25519"),
                known_hosts_file=Path("known_hosts"),
            )
        )

        # Moving to a third CWD afterwards must not alter either client's pinned paths or mux key.
        monkeypatch.chdir(dir_c)
        assert client_a.config.identity_file == dir_a / "id_ed25519"
        assert client_a.config.known_hosts_file == dir_a / "known_hosts"
        assert client_b.config.identity_file == dir_b / "id_ed25519"
        assert client_b.config.known_hosts_file == dir_b / "known_hosts"

        assert client_a.control_path is not None
        assert client_b.control_path is not None
        assert client_a.control_path != client_b.control_path

        argv_a = client_a.build_ssh_argv("true")
        argv_b = client_b.build_ssh_argv("true")
        assert f'UserKnownHostsFile="{dir_a / "known_hosts"}"' in argv_a
        assert argv_a[argv_a.index("-i") + 1] == str(dir_a / "id_ed25519")
        assert f'UserKnownHostsFile="{dir_b / "known_hosts"}"' in argv_b
        assert argv_b[argv_b.index("-i") + 1] == str(dir_b / "id_ed25519")

        # Symlink + '..' traversal must NOT be lexically collapsed (abspath would corrupt it).
        keys_team = tmp_path / "keys" / "team"
        keys_team.mkdir(parents=True)
        work_dir = tmp_path / "work"
        work_dir.mkdir()
        (work_dir / "link").symlink_to(keys_team)
        monkeypatch.chdir(work_dir)
        sym_client = GuestSshClient(
            SshConfig(
                port=2248,
                identity_file=Path("link/../id_ed25519"),
                known_hosts_file=Path("link/../known_hosts"),
            )
        )
        assert sym_client.config.identity_file == work_dir / "link" / ".." / "id_ed25519"
        assert sym_client.config.known_hosts_file == work_dir / "link" / ".." / "known_hosts"
        assert sym_client.config.identity_file.resolve() == tmp_path / "keys" / "id_ed25519"
        assert sym_client.config.known_hosts_file.resolve() == tmp_path / "keys" / "known_hosts"


class TestControlMasterMultiplexing:
    def test_validates_multiplex_and_control_persist(self) -> None:
        with pytest.raises(SshError, match="multiplex must be a boolean"):
            SshConfig(multiplex=1)  # type: ignore[arg-type]
        for bad_persist in (True, False, -1, 86401, "300"):
            with pytest.raises(SshError, match="control_persist"):
                SshConfig(control_persist=bad_persist)  # type: ignore[arg-type]

        client_zero = GuestSshClient(SshConfig(control_persist=0))
        argv_zero = client_zero.build_ssh_argv("true")
        assert "ControlPersist=no" in argv_zero

        client_600 = GuestSshClient(SshConfig(control_persist=600))
        argv_600 = client_600.build_ssh_argv("true")
        assert "ControlPersist=600" in argv_600

    def test_control_path_deterministic_short_and_falls_back_when_long_or_unsafe(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        c1 = GuestSshClient(SshConfig(port=2222, known_hosts_file=tmp_path / "kh"))
        c2 = GuestSshClient(SshConfig(port=2222, known_hosts_file=tmp_path / "kh"))
        c3 = GuestSshClient(SshConfig(port=2223, known_hosts_file=tmp_path / "kh"))
        c_remote = GuestSshClient(
            SshConfig(host="10.0.0.5", port=2222, known_hosts_file=tmp_path / "kh")
        )
        p1 = c1.control_path
        p2 = c2.control_path
        p3 = c3.control_path
        p_remote = c_remote.control_path
        assert p1 is not None and p2 is not None and p3 is not None and p_remote is not None
        assert p1 == p2
        strict = GuestSshClient(
            SshConfig(port=2222, known_hosts_file=tmp_path / "kh", require_known_host=True)
        )
        assert strict.control_path is not None and strict.control_path != p1
        assert f'ControlPath="{strict.control_path}"' in strict.build_ssh_argv("true")
        assert p1 != p3
        assert p1 != p_remote
        assert p1.name.startswith("m-l-2222-") and p1.name.endswith(".sock")
        assert len(p1.name) == len("m-l-2222-") + 12 + len(".sock")
        assert len(os.fsencode(p1)) < CONTROL_SOCKET_PATH_LIMIT
        remote_tag = ssh_host_tag("10.0.0.5")
        assert remote_tag.startswith("h") and len(remote_tag) == 7
        assert p_remote.name.startswith(f"m-{remote_tag}-2222-")
        assert len(os.fsencode(p_remote)) < CONTROL_SOCKET_PATH_LIMIT

        # A 90-95 byte XDG_RUNTIME_DIR ControlPath candidate must fall back cleanly (< 86 bytes
        # to leave headroom for OpenSSH muxserver_listen's +17-byte temp suffix).
        filename_len = len(os.fsencode(p1.name))
        # Target candidate length = 92 bytes: len(xdg) + len("/simbox-ssh/") + filename_len == 92.
        xdg_len = 92 - len("/simbox-ssh/") - filename_len
        xdg_92 = "/" + "r" * (xdg_len - 1)
        assert 90 <= len(os.fsencode(Path(xdg_92) / "simbox-ssh" / p1.name)) <= 95
        monkeypatch.setenv("XDG_RUNTIME_DIR", xdg_92)
        p_92_fallback = c1.control_path
        assert p_92_fallback is not None
        assert len(os.fsencode(p_92_fallback)) < CONTROL_SOCKET_PATH_LIMIT
        assert str(p_92_fallback).startswith(os.environ["TMPDIR"])

        # Long XDG_RUNTIME_DIR (>80 chars) falls back to short TMPDIR candidate.
        monkeypatch.setenv("XDG_RUNTIME_DIR", "/" + "a" * 90)
        p_fallback = c1.control_path
        assert p_fallback is not None
        assert len(os.fsencode(p_fallback)) < CONTROL_SOCKET_PATH_LIMIT
        assert str(p_fallback).startswith(os.environ["TMPDIR"])

        # Unsafe XDG_RUNTIME_DIR containing '%' or '"' falls back safely.
        monkeypatch.setenv("XDG_RUNTIME_DIR", '/tmp/bad"dir')
        p_safe = c1.control_path
        assert p_safe is not None
        assert '"' not in str(p_safe)
        assert len(os.fsencode(p_safe)) < CONTROL_SOCKET_PATH_LIMIT

    def test_resolve_control_path_skips_symlinked_and_foreign_uid_squatted_dirs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        xdg_dir = Path(os.environ["XDG_RUNTIME_DIR"])
        tmp_dir = Path(os.environ["TMPDIR"])
        client = GuestSshClient(SshConfig(port=2247, known_hosts_file=tmp_path / "kh"))

        # 1. Symlinked XDG_RUNTIME_DIR/simbox-ssh is skipped in favor of TMPDIR candidate.
        decoy = tmp_path / "decoy"
        decoy.mkdir()
        xdg_mux = xdg_dir / "simbox-ssh"
        xdg_mux.symlink_to(decoy)
        p_sym = client.control_path
        assert p_sym is not None
        assert p_sym.parent == tmp_dir / f"simbox-ssh-{os.getuid()}"
        xdg_mux.unlink()

        # 2. Foreign-UID squatted XDG_RUNTIME_DIR/simbox-ssh is skipped in favor of TMPDIR.
        xdg_mux.mkdir(mode=0o700)
        xdg_mux_ino = os.stat(xdg_mux).st_ino
        real_fstat = os.fstat

        def fake_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            if st.st_ino == xdg_mux_ino:
                return os.stat_result(
                    (
                        st.st_mode,
                        st.st_ino,
                        st.st_dev,
                        st.st_nlink,
                        st.st_uid + 1,
                        st.st_gid,
                        st.st_size,
                        st.st_atime,
                        st.st_mtime,
                        st.st_ctime,
                    )
                )
            return st

        with patch("simbox.iphone.os.fstat", side_effect=fake_fstat):
            p_squat = client.control_path
        assert p_squat is not None
        assert p_squat.parent == tmp_dir / f"simbox-ssh-{os.getuid()}"

    def test_ensure_control_dir_enforces_0700_and_rejects_symlinks_and_foreign_uid(
        self, tmp_path: Path
    ) -> None:
        mux_dir = tmp_path / "simbox-ssh"
        ensure_control_dir(mux_dir)
        assert stat.S_IMODE(mux_dir.stat().st_mode) == 0o700

        # Tightens loose permissions back to 0o700.
        mux_dir.chmod(0o755)
        ensure_control_dir(mux_dir)
        assert stat.S_IMODE(mux_dir.stat().st_mode) == 0o700

        # Rejects symlink.
        sym_dir = tmp_path / "sym-ssh"
        sym_dir.symlink_to(mux_dir)
        with pytest.raises(SshError, match="must not be a symlink"):
            ensure_control_dir(sym_dir)

        # Rejects regular file.
        reg_file = tmp_path / "not-a-dir"
        reg_file.write_text("x", encoding="utf-8")
        with pytest.raises(SshError, match="not a directory"):
            ensure_control_dir(reg_file)

        # Rejects foreign UID.
        real_fstat = os.fstat

        def fake_fstat(fd: int) -> os.stat_result:
            st = real_fstat(fd)
            return os.stat_result(
                (
                    st.st_mode,
                    st.st_ino,
                    st.st_dev,
                    st.st_nlink,
                    st.st_uid + 1,
                    st.st_gid,
                    st.st_size,
                    st.st_atime,
                    st.st_mtime,
                    st.st_ctime,
                )
            )

        with (
            patch("simbox.iphone.os.fstat", side_effect=fake_fstat),
            pytest.raises(SshError, match="owned by uid"),
        ):
            ensure_control_dir(mux_dir)

    def test_close_master_and_close_ssh_masters_for_port(self, tmp_path: Path) -> None:
        client = GuestSshClient(SshConfig(port=2244, known_hosts_file=tmp_path / "kh"))
        assert client.close_master() is False  # socket does not exist yet
        assert GuestSshClient(SshConfig(port=2244, multiplex=False)).close_master() is False

        ctrl_path = client.control_path
        assert ctrl_path is not None
        ensure_control_dir(ctrl_path.parent)

        # Bind a real Unix socket so S_ISSOCK is True.
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(ctrl_path))
            srv.listen(1)

            # 1. Clean `-O exit` success returns True.
            with patch("subprocess.run", return_value=_completed()) as mock_run:
                assert client.close_master() is True
            assert "-O" in mock_run.call_args.args[0]
            assert "exit" in mock_run.call_args.args[0]

            # 2. Failed `-O exit` + failed `-O check` unlinks dead Unix socket and returns True.
            with patch(
                "subprocess.run",
                side_effect=[
                    _completed(
                        returncode=255, stderr="Control socket connect(path): Connection refused"
                    ),
                    _completed(
                        returncode=255, stderr="Control socket connect(path): Connection refused"
                    ),
                ],
            ):
                assert client.close_master() is True
            assert not os.path.lexists(ctrl_path)
        finally:
            srv.close()

        # 3. close_ssh_masters_for_port scopes strictly by host tag AND port, ignoring
        # remote hosts on the same port and non-socket regular files.
        remote_tag = ssh_host_tag("10.0.0.5")
        s1 = ctrl_path.parent / "m-l-2244-111111111111.sock"
        s_other_port = ctrl_path.parent / "m-l-2299-222222222222.sock"
        s_remote_same_port = ctrl_path.parent / f"m-{remote_tag}-2244-444444444444.sock"
        s_regular = ctrl_path.parent / "m-l-2244-333333333333.sock"
        s_regular.write_text("not a socket", encoding="utf-8")

        sock1 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock3 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock1.bind(str(s1))
            sock1.listen(1)
            sock2.bind(str(s_other_port))
            sock2.listen(1)
            sock3.bind(str(s_remote_same_port))
            sock3.listen(1)
            with patch(
                "subprocess.run",
                side_effect=[
                    _completed(
                        returncode=255, stderr="Control socket connect(path): Connection refused"
                    ),
                    _completed(
                        returncode=255, stderr="Control socket connect(path): Connection refused"
                    ),
                ],
            ):
                count = close_ssh_masters_for_port(2244)
            assert count == 1
            assert not os.path.lexists(s1)
            assert os.path.lexists(s_other_port)
            # Remote host on the exact same port 2244 must remain untouched!
            assert os.path.lexists(s_remote_same_port)
            assert s_regular.is_file()

            # Closing explicitly for host="10.0.0.5" closes ONLY the remote host socket.
            with patch(
                "subprocess.run",
                side_effect=[
                    _completed(
                        returncode=255, stderr="Control socket connect(path): Connection refused"
                    ),
                    _completed(
                        returncode=255, stderr="Control socket connect(path): Connection refused"
                    ),
                ],
            ):
                remote_count = close_ssh_masters_for_port(2244, host="10.0.0.5")
            assert remote_count == 1
            assert not os.path.lexists(s_remote_same_port)
            assert os.path.lexists(s_other_port)
        finally:
            sock1.close()
            sock2.close()
            sock3.close()
            s_other_port.unlink(missing_ok=True)
            s_remote_same_port.unlink(missing_ok=True)
            s_regular.unlink(missing_ok=True)

        # 4. Loose permissions (!= 0o700) on control dir are ignored safely.
        ctrl_path.parent.chmod(0o755)
        try:
            assert close_ssh_masters_for_port(2244) == 0
        finally:
            ctrl_path.parent.chmod(0o700)

    def test_close_or_unlink_shares_single_monotonic_deadline_and_recovery_honors_budget(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(SshConfig(port=2248, known_hosts_file=tmp_path / "kh"))
        ctrl_path = client.control_path
        assert ctrl_path is not None
        ensure_control_dir(ctrl_path.parent)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(ctrl_path))
            srv.listen(1)

            # close_or_unlink_control_socket shares one deadline across -O exit and -O check.
            seen_timeouts: list[float] = []
            clock = {"t": 100.0}

            def fake_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_timeouts.append(float(kwargs["timeout"]))  # type: ignore[arg-type]
                clock["t"] += 0.6
                return _completed(
                    returncode=255, stderr="Control socket connect(path): Connection refused"
                )

            with (
                patch("simbox.iphone.time.monotonic", side_effect=lambda: clock["t"]),
                patch("subprocess.run", side_effect=fake_run),
            ):
                assert (
                    close_or_unlink_control_socket(
                        ctrl_path, target="simbox@127.0.0.1", port=2248, timeout=1.0
                    )
                    is True
                )
            assert len(seen_timeouts) == 2
            assert seen_timeouts[0] == pytest.approx(1.0)
            assert seen_timeouts[1] == pytest.approx(0.4)
        finally:
            srv.close()

        # Re-bind and verify _exec forwards remaining budget (< 5.0s) into stale-socket recovery.
        srv2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv2.bind(str(ctrl_path))
            srv2.listen(1)
            recorded_timeouts: list[float] = []

            def spy_run(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                recorded_timeouts.append(float(kwargs["timeout"]))  # type: ignore[arg-type]
                if "-O" in argv:
                    return _completed(
                        returncode=255, stderr="Control socket connect(path): Connection refused"
                    )
                if len(recorded_timeouts) == 1:
                    return _completed(
                        returncode=255, stderr="Control socket connect(path): Connection refused"
                    )
                return _completed(returncode=0, stdout="ok\n")

            with patch("subprocess.run", side_effect=spy_run):
                assert client.run("true", timeout=0.8, retry_on_stale_mux=True).stdout == "ok\n"
            assert len(recorded_timeouts) == 3
            assert recorded_timeouts[1] <= 0.8
        finally:
            srv2.close()

    def test_close_ssh_masters_for_port_shares_monotonic_deadline_across_dirs_and_sockets(
        self,
    ) -> None:
        uid = os.getuid()
        with tempfile.TemporaryDirectory(prefix="sbx-bgt-", dir="/tmp") as root_str:
            root = Path(root_str)
            xdg_root = root / "xdg"
            tmp_root = root / "tmp"
            xdg_root.mkdir(mode=0o700)
            tmp_root.mkdir(mode=0o700)
            dir1 = ensure_control_dir(xdg_root / "simbox-ssh")
            dir2 = ensure_control_dir(tmp_root / f"simbox-ssh-{uid}")

            s1 = dir1 / "m-l-2287-aaaaaaaaaaaa.sock"
            s2 = dir1 / "m-l-2287-bbbbbbbbbbbb.sock"
            s3 = dir2 / "m-l-2287-cccccccccccc.sock"
            socks = [socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) for _ in range(3)]
            try:
                for srv, path in zip(socks, (s1, s2, s3), strict=True):
                    srv.bind(str(path))
                    srv.listen(1)

                clock = {"t": 200.0}
                calls: list[tuple[Path, float]] = []

                def fake_close(
                    control_path: Path,
                    *,
                    target: str,
                    port: int | None = None,
                    timeout: float = 5.0,
                ) -> bool:
                    assert target == "simbox@127.0.0.1"
                    assert port == 2287
                    calls.append((control_path, timeout))
                    clock["t"] += 0.6
                    return True

                with (
                    patch.dict(
                        os.environ,
                        {"XDG_RUNTIME_DIR": str(xdg_root), "TMPDIR": str(tmp_root)},
                    ),
                    patch("simbox.iphone.time.monotonic", side_effect=lambda: clock["t"]),
                    patch("simbox.ssh.mux.close_or_unlink_control_socket", side_effect=fake_close),
                ):
                    closed = close_ssh_masters_for_port(2287, timeout=1.0)

                assert closed == 2
                assert len(calls) == 2
                assert calls[0][0] == s1
                assert calls[0][1] == pytest.approx(1.0)
                assert calls[1][0] == s2
                assert calls[1][1] == pytest.approx(0.4)
                # s3 in the second directory must be skipped once budget is exhausted.
            finally:
                for srv in socks:
                    srv.close()

    def test_control_dir_lock_contention_respects_timeout_and_deducts_wait_time(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(SshConfig(port=2288, known_hosts_file=tmp_path / "kh"))
        ctrl_path = client.control_path
        assert ctrl_path is not None
        ensure_control_dir(ctrl_path.parent)
        lock_file = ctrl_path.parent / ".simbox-mux.lock"

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        lock_fd = os.open(lock_file, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            srv.bind(str(ctrl_path))
            srv.listen(1)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)

            # 1. Held lock causes both helpers to return False promptly within timeout without
            # invoking subprocess.run or unlinking the socket.
            t0 = time.monotonic()
            with patch("subprocess.run") as mock_run:
                assert (
                    close_or_unlink_control_socket(
                        ctrl_path, target="simbox@127.0.0.1", port=2288, timeout=0.12
                    )
                    is False
                )
                assert client._recover_stale_control_socket(timeout=0.12) is False
            elapsed = time.monotonic() - t0
            assert elapsed < 1.5, f"Lock contention took {elapsed:.2f}s (expected < 1.5s)"
            mock_run.assert_not_called()
            assert os.path.lexists(ctrl_path)

            # 2. If the lock is released mid-wait, _recover_stale_control_socket deducts lock wait
            # time deterministically from the subprocess.run probe timeout (no scheduling race).
            clock = {"t": 100.0}
            contention_count = {"n": 0}
            real_flock = fcntl.flock

            def fake_sleep(seconds: float) -> None:
                clock["t"] += seconds

            def deterministic_flock(fd: int, op: int) -> None:
                try:
                    real_flock(fd, op)
                except BlockingIOError:
                    contention_count["n"] += 1
                    if contention_count["n"] == 5:
                        real_flock(lock_fd, fcntl.LOCK_UN)
                    raise

            seen_probe_timeouts: list[float] = []

            def spy_probe(argv: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_probe_timeouts.append(float(kwargs["timeout"]))  # type: ignore[arg-type]
                return _completed(
                    returncode=255, stderr="Control socket connect(path): Connection refused"
                )

            with (
                patch("simbox.iphone.time.monotonic", side_effect=lambda: clock["t"]),
                patch("simbox.iphone.time.sleep", side_effect=fake_sleep),
                patch("fcntl.flock", side_effect=deterministic_flock),
                patch("subprocess.run", side_effect=spy_probe),
            ):
                recovered = client._recover_stale_control_socket(timeout=0.5)
            assert recovered is True
            assert contention_count["n"] == 5
            assert len(seen_probe_timeouts) == 1
            assert seen_probe_timeouts[0] == pytest.approx(0.40)
            assert not os.path.lexists(ctrl_path)
        finally:
            with contextlib.suppress(OSError):
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(lock_fd)
            srv.close()

    def test_stale_socket_automatic_recovery_requires_opt_in_and_retries_once(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(SshConfig(port=2245, known_hosts_file=tmp_path / "kh"))
        ctrl_path = client.control_path
        assert ctrl_path is not None
        ensure_control_dir(ctrl_path.parent)

        # 1. Default run() and run_bytes() (retry_on_stale_mux=False) MUST NEVER replay or touch
        # the control socket even on pre-session mux connect diagnostics!
        srv_default = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv_default.bind(str(ctrl_path))
            srv_default.listen(1)
            mux_err = f"Control socket connect({ctrl_path}): Connection refused"
            with (
                patch(
                    "subprocess.run",
                    return_value=_completed(returncode=255, stderr=mux_err),
                ) as mock_run_default,
                patch.object(
                    client,
                    "_recover_stale_control_socket",
                    wraps=client._recover_stale_control_socket,
                ) as spy_recover,
                pytest.raises(SshError, match="Control socket connect"),
            ):
                client.run("echo non-idempotent")
            assert mock_run_default.call_count == 1
            spy_recover.assert_not_called()
            assert os.path.lexists(ctrl_path)

            with (
                patch(
                    "subprocess.run",
                    return_value=_completed_bytes(returncode=255, stderr=mux_err.encode("utf-8")),
                ) as mock_bytes_default,
                patch.object(
                    client,
                    "_recover_stale_control_socket",
                    wraps=client._recover_stale_control_socket,
                ) as spy_recover_bytes,
                pytest.raises(SshError, match="Control socket connect"),
            ):
                client.run_bytes("echo non-idempotent")
            assert mock_bytes_default.call_count == 1
            spy_recover_bytes.assert_not_called()
            assert os.path.lexists(ctrl_path)
        finally:
            srv_default.close()
            ctrl_path.unlink(missing_ok=True)

        # 2. Explicit opt-in retry_on_stale_mux=True DOES recover dead socket and retry once.
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(ctrl_path))
            srv.listen(1)
            with patch(
                "subprocess.run",
                side_effect=[
                    _completed(
                        returncode=255,
                        stderr=f"Control socket connect({ctrl_path}): Connection refused",
                    ),
                    _completed(
                        returncode=255, stderr="Control socket connect(path): Connection refused"
                    ),  # -O check
                    _completed(returncode=0, stdout="recovered\n"),
                ],
            ) as mock_run:
                proc = client.run("true", retry_on_stale_mux=True)
            assert proc.stdout == "recovered\n"
            assert not os.path.lexists(ctrl_path)
            assert mock_run.call_count == 3
        finally:
            srv.close()

        srv_b = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv_b.bind(str(ctrl_path))
            srv_b.listen(1)
            with patch(
                "subprocess.run",
                side_effect=[
                    _completed_bytes(
                        returncode=255,
                        stderr=f"mux_client_hello_exchange({ctrl_path}): broken".encode(),
                    ),
                    _completed(
                        returncode=255, stderr="Control socket connect(path): Connection refused"
                    ),  # -O check
                    _completed_bytes(returncode=0, stdout=b"ok-bytes"),
                ],
            ) as mock_run_b:
                proc_b = client.run_bytes("true", retry_on_stale_mux=True)
            assert proc_b.stdout == b"ok-bytes"
            assert not os.path.lexists(ctrl_path)
            assert mock_run_b.call_count == 3
        finally:
            srv_b.close()

        # 3. Non-mux exit 255 AND mid-session mux_client_read_packet MUST NEVER recover or retry
        # even when retry_on_stale_mux=True AND a socket exists on disk!
        srv_neg = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv_neg.bind(str(ctrl_path))
            srv_neg.listen(1)
            for no_retry_stderr in (
                "Connection closed by remote host",
                "mux_client_read_packet: read header failed: Broken pipe",
            ):
                with (
                    patch(
                        "subprocess.run",
                        return_value=_completed(returncode=255, stderr=no_retry_stderr),
                    ) as mock_no_retry,
                    patch.object(
                        client,
                        "_recover_stale_control_socket",
                        wraps=client._recover_stale_control_socket,
                    ) as mock_recover,
                    pytest.raises(SshError, match=no_retry_stderr),
                ):
                    client.run("true", retry_on_stale_mux=True)
                assert mock_no_retry.call_count == 1
                mock_recover.assert_not_called()
                assert os.path.lexists(ctrl_path)

                with (
                    patch(
                        "subprocess.run",
                        return_value=_completed_bytes(
                            returncode=255, stderr=no_retry_stderr.encode("utf-8")
                        ),
                    ) as mock_bytes_no_retry,
                    patch.object(
                        client,
                        "_recover_stale_control_socket",
                        wraps=client._recover_stale_control_socket,
                    ) as mock_recover_bytes,
                    pytest.raises(SshError, match=no_retry_stderr),
                ):
                    client.run_bytes("true", retry_on_stale_mux=True)
                assert mock_bytes_no_retry.call_count == 1
                mock_recover_bytes.assert_not_called()
                assert os.path.lexists(ctrl_path)
        finally:
            srv_neg.close()
            ctrl_path.unlink(missing_ok=True)

        # 4. run_stream_stdin must NEVER replay or call _recover_stale_control_socket (whether
        # 0 bytes or >0 bytes were written).
        srv2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv2.bind(str(ctrl_path))
            srv2.listen(1)
            for write_payload in (b"", b"already-sent-bytes"):
                writer_calls = {"n": 0}

                def counting_writer(
                    fh: object,
                    payload: bytes = write_payload,
                    calls: dict[str, int] = writer_calls,
                ) -> None:
                    calls["n"] += 1
                    assert hasattr(fh, "write")
                    if payload:
                        fh.write(payload)  # type: ignore[attr-defined]

                py_mux_err = (
                    "import sys; sys.stdin.buffer.read(); "
                    "sys.stderr.write('Control socket connect: Connection refused\\n'); "
                    "sys.exit(255)"
                )
                with (
                    patch.object(
                        client, "build_ssh_argv", return_value=[sys.executable, "-c", py_mux_err]
                    ),
                    patch.object(
                        client,
                        "_recover_stale_control_socket",
                        return_value=True,
                    ) as mock_stream_recover,
                    pytest.raises(SshError, match="Control socket connect"),
                ):
                    client.run_stream_stdin("ignored", counting_writer, timeout=5.0)
                assert writer_calls["n"] == 1
                mock_stream_recover.assert_not_called()
        finally:
            srv2.close()
            ctrl_path.unlink(missing_ok=True)

        # 5. IphoneBridge opts in ONLY for read-only idempotent probes, never mutating actions.
        ssh_mock = MagicMock(spec=GuestSshClient)
        bridge = IphoneBridge(ssh_mock)
        ssh_mock.run.return_value = _completed(
            stdout="MACOS_VERSION=27.2\nARCH=arm64\nSIMCTL_AVAILABLE=0\n"
        )
        bridge.check_environment()
        assert ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux") is True
        assert ssh_mock.run.call_args.kwargs.get("timeout") == _SIMCTL_LIST_TIMEOUT + 10.0

        ssh_mock.run.return_value = _completed(stdout=json.dumps({"devices": {}}))
        bridge.list_devices()
        assert ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux") is True
        assert ssh_mock.run.call_args.kwargs.get("timeout") == _SIMCTL_LIST_TIMEOUT + 10.0

        ssh_mock.run.return_value = _completed(
            stdout="MACOS_VERSION=27.2\nARCH=arm64\nSIMCTL_AVAILABLE=0\n"
        )
        bridge.probe_environment_and_devices()
        assert ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux") is True
        assert ssh_mock.run.call_args.kwargs.get("timeout") == _SIMCTL_LIST_TIMEOUT + 10.0

        ssh_mock.run.return_value = _completed(stdout="ok\n")
        bridge.boot(SAMPLE_UDID)
        assert not ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux", False)
        bridge.shutdown(SAMPLE_UDID)
        assert not ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux", False)
        bridge.launch_app(SAMPLE_UDID, "com.example.App")
        assert not ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux", False)
        bridge.open_url(SAMPLE_UDID, "https://example.com")
        assert not ssh_mock.run.call_args.kwargs.get("retry_on_stale_mux", False)

    def test_stale_socket_inode_replacement_race_does_not_unlink_replacement(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(SshConfig(port=2253, known_hosts_file=tmp_path / "kh"))
        ctrl_path = client.control_path
        assert ctrl_path is not None
        ensure_control_dir(ctrl_path.parent)

        # (a) Simulate replacement between -O check and post-check lstat in
        # _recover_stale_control_socket.
        srv_old = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv_new: socket.socket | None = None
        try:
            srv_old.bind(str(ctrl_path))
            srv_old.listen(1)
            old_ino = os.lstat(ctrl_path).st_ino
            new_ino_holder: dict[str, int] = {}

            def replace_during_check(
                argv: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                nonlocal srv_new
                assert "-O" in argv and "check" in argv
                ctrl_path.unlink()
                srv_new = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv_new.bind(str(ctrl_path))
                srv_new.listen(1)
                new_ino_holder["ino"] = os.lstat(ctrl_path).st_ino
                return _completed(
                    returncode=255, stderr="Control socket connect(path): Connection refused"
                )

            with patch("subprocess.run", side_effect=replace_during_check):
                assert client._recover_stale_control_socket(timeout=2.0) is False

            assert os.path.lexists(ctrl_path)
            assert new_ino_holder["ino"] != old_ino
            assert os.lstat(ctrl_path).st_ino == new_ino_holder["ino"]
        finally:
            srv_old.close()
            if srv_new is not None:
                srv_new.close()
            ctrl_path.unlink(missing_ok=True)

        # (b) Same replacement race in close_or_unlink_control_socket must keep the live socket.
        srv_old2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv_new2: socket.socket | None = None
        try:
            srv_old2.bind(str(ctrl_path))
            srv_old2.listen(1)
            old_ino2 = os.lstat(ctrl_path).st_ino
            new_ino2_holder: dict[str, int] = {}

            def replace_during_close_check(
                argv: list[str], **_kwargs: object
            ) -> subprocess.CompletedProcess[str]:
                nonlocal srv_new2
                if "exit" in argv:
                    return _completed(returncode=255, stderr="exit failed")
                assert "check" in argv
                ctrl_path.unlink()
                srv_new2 = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                srv_new2.bind(str(ctrl_path))
                srv_new2.listen(1)
                new_ino2_holder["ino"] = os.lstat(ctrl_path).st_ino
                return _completed(
                    returncode=255, stderr="Control socket connect(path): Connection refused"
                )

            with patch("subprocess.run", side_effect=replace_during_close_check):
                assert (
                    close_or_unlink_control_socket(
                        ctrl_path, target="simbox@127.0.0.1", port=2253, timeout=2.0
                    )
                    is False
                )
            assert os.path.lexists(ctrl_path)
            assert new_ino2_holder["ino"] != old_ino2
            assert os.lstat(ctrl_path).st_ino == new_ino2_holder["ino"]
        finally:
            srv_old2.close()
            if srv_new2 is not None:
                srv_new2.close()
            ctrl_path.unlink(missing_ok=True)

    def test_run_stream_stdin_passes_raw_io_and_never_replays_after_partial_broken_pipe(
        self, tmp_path: Path
    ) -> None:
        # End-to-end subprocess regression: writer receives proc.stdin directly (real IO[bytes]),
        # and when the child reads 16384 bytes from stdin and exits 255 with
        # "Control socket connect: read=16384" while writer performs a single large 512 KiB
        # write hitting BrokenPipeError, writer MUST be called ONLY ONCE (no retry).
        client = GuestSshClient(SshConfig(port=2250, known_hosts_file=tmp_path / "kh"))
        ctrl_path = client.control_path
        assert ctrl_path is not None
        ensure_control_dir(ctrl_path.parent)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            srv.bind(str(ctrl_path))
            srv.listen(1)
            writer_calls = {"n": 0}
            seen_streams: list[object] = []

            def large_single_write(fh: object) -> None:
                writer_calls["n"] += 1
                seen_streams.append(fh)
                assert isinstance(fh, io.IOBase)
                fh.write(b"X" * (512 * 1024))  # type: ignore[attr-defined]

            py_partial_read = (
                "import sys\n"
                "buf = bytearray()\n"
                "target = 16384\n"
                "while len(buf) < target:\n"
                "    chunk = sys.stdin.buffer.read(target - len(buf))\n"
                "    if not chunk:\n"
                "        break\n"
                "    buf.extend(chunk)\n"
                "sys.stderr.write(f'Control socket connect: read={len(buf)}\\n')\n"
                "sys.stderr.flush()\n"
                "sys.exit(255)\n"
            )
            with (
                patch.object(
                    client, "build_ssh_argv", return_value=[sys.executable, "-c", py_partial_read]
                ),
                patch.object(
                    client,
                    "_recover_stale_control_socket",
                    return_value=True,
                ) as mock_partial_recover,
                pytest.raises(SshError, match="Control socket connect: read=16384"),
            ):
                client.run_stream_stdin("ignored", large_single_write, timeout=10.0)

            assert writer_calls["n"] == 1
            assert len(seen_streams) == 1
            assert isinstance(seen_streams[0], io.IOBase)
            mock_partial_recover.assert_not_called()
            assert os.path.lexists(ctrl_path)
        finally:
            srv.close()
            ctrl_path.unlink(missing_ok=True)

    def test_pinned_control_path_prevents_toctou_mismatch_in_argv_and_recovery(
        self, tmp_path: Path
    ) -> None:
        xdg_dir = Path(os.environ["XDG_RUNTIME_DIR"])
        tmp_dir = Path(os.environ["TMPDIR"])
        kh_file = tmp_path / "nested-kh" / "known_hosts"
        client = GuestSshClient(SshConfig(port=2251, known_hosts_file=kh_file))

        # Public build_*_argv methods must remain completely side-effect-free.
        xdg_mux = xdg_dir / "simbox-ssh"
        tmp_mux = tmp_dir / f"simbox-ssh-{os.getuid()}"
        assert not kh_file.parent.exists()
        assert not xdg_mux.exists()
        _ = client.build_ssh_argv("true")
        local_src = tmp_path / "upload.txt"
        local_src.write_text("hi", encoding="utf-8")
        _ = client.build_scp_to_guest_argv(local_src, "/tmp/upload.txt")
        _ = client.build_scp_from_guest_argv("/tmp/upload.txt", tmp_path / "dl.txt")
        assert not kh_file.parent.exists()
        assert not xdg_mux.exists()

        # Make the highest-priority mux dir unusable (symlinked squat) so _prepare_control_path
        # must fall back to TMPDIR/simbox-ssh-<uid>, create/verify it with 0o700, pin THAT exact
        # fallback path in argv, and pass THAT exact fallback path to stale-socket recovery even
        # if the higher-priority XDG_RUNTIME_DIR becomes usable again before recovery runs!
        decoy = tmp_path / "squat-decoy"
        decoy.mkdir()
        xdg_mux.symlink_to(decoy)

        expected_fallback = tmp_mux / client._control_socket_filename()
        ensure_control_dir(tmp_mux)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        seen_argvs: list[list[str]] = []
        try:
            srv.bind(str(expected_fallback))
            srv.listen(1)

            def fake_run(argv: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
                seen_argvs.append(list(argv))
                if len(seen_argvs) == 1:
                    # Mid-flight TOCTOU: remove the squat in XDG_RUNTIME_DIR so a fresh
                    # self.control_path lookup would now resolve to XDG_RUNTIME_DIR instead of
                    # the fallback path that was actually passed in argv!
                    if os.path.lexists(xdg_mux):
                        xdg_mux.unlink()
                    return _completed(
                        returncode=255,
                        stderr=f"Control socket connect({expected_fallback}): Connection refused",
                    )
                if "-O" in argv and "check" in argv:
                    return _completed(
                        returncode=255, stderr="Control socket connect(path): Connection refused"
                    )
                return _completed(returncode=0, stdout="ok-pinned\n")

            with patch("subprocess.run", side_effect=fake_run):
                proc = client.run("echo pinned", retry_on_stale_mux=True)

            assert proc.stdout == "ok-pinned\n"
            assert len(seen_argvs) == 3
            expected_opt = f'ControlPath="{expected_fallback}"'
            # Attempt 0 argv, -O check recovery argv, and Attempt 1 retry argv must ALL reference
            # the exact pinned fallback path, never the newly un-squatted XDG_RUNTIME_DIR path.
            assert expected_opt in seen_argvs[0]
            assert expected_opt in seen_argvs[1]
            assert expected_opt in seen_argvs[2]
            assert not os.path.lexists(expected_fallback)
            assert stat.S_IMODE(tmp_mux.stat().st_mode) == 0o700
        finally:
            srv.close()
            expected_fallback.unlink(missing_ok=True)
            if os.path.lexists(xdg_mux):
                xdg_mux.unlink()

        # Also verify fallback when the first candidate fails ensure_control_dir (e.g., regular
        # file placed at XDG_RUNTIME_DIR/simbox-ssh) across copy_to_guest and run_bytes.
        xdg_mux.write_text("not-a-dir", encoding="utf-8")
        try:
            with patch("subprocess.run", return_value=_completed()) as mock_scp:
                client.copy_to_guest(local_src, "/tmp/upload.txt")
            assert f'ControlPath="{expected_fallback}"' in mock_scp.call_args.args[0]

            with patch("subprocess.run", return_value=_completed()) as mock_dl:
                client.copy_from_guest("/tmp/upload.txt", tmp_path / "dl.txt")
            assert f'ControlPath="{expected_fallback}"' in mock_dl.call_args.args[0]

            with patch("subprocess.run", return_value=_completed_bytes(stdout=b"ok")) as mock_bytes:
                client.run_bytes("true")
            assert f'ControlPath="{expected_fallback}"' in mock_bytes.call_args.args[0]
        finally:
            xdg_mux.unlink(missing_ok=True)

    def test_unwritable_and_dangling_xdg_runtime_dir_agrees_across_control_path_and_cleanup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if os.geteuid() == 0:
            pytest.skip("chmod 0o500 remains writable as root")

        with tempfile.TemporaryDirectory(prefix="sbx-ro-", dir="/tmp") as td:
            root = Path(td)
            ro_parent = root / "ro"
            ro_parent.mkdir(mode=0o700)
            ro_parent.chmod(0o500)
            dangling = root / "dangling"
            dangling.symlink_to(root / "does-not-exist")
            tmp_fallback = root / "t"
            tmp_fallback.mkdir(mode=0o700)

            try:
                monkeypatch.setenv("TMPDIR", str(tmp_fallback))
                expected_dir = tmp_fallback / f"simbox-ssh-{os.getuid()}"
                client = GuestSshClient(
                    SshConfig(port=2299, known_hosts_file=tmp_path / "kh", multiplex=True)
                )

                for bad_xdg in (ro_parent / "missing", dangling):
                    monkeypatch.setenv("XDG_RUNTIME_DIR", str(bad_xdg))
                    resolved = client.control_path
                    assert resolved is not None
                    assert resolved.parent == expected_dir
                    assert f'ControlPath="{resolved}"' in client.build_ssh_argv("true")

                    prepared = client._prepare_control_path()
                    assert prepared == resolved
                    assert expected_dir.is_dir()

                    # Bind a real Unix socket at the fallback path and verify BOTH
                    # close_master() and close_ssh_masters_for_port() find and clean it up.
                    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    try:
                        srv.bind(str(resolved))
                        srv.listen(1)
                        with patch(
                            "subprocess.run",
                            return_value=_completed(returncode=0),
                        ) as mock_exit:
                            assert client.close_master() is True
                        assert f'ControlPath="{resolved}"' in mock_exit.call_args.args[0]

                        with patch(
                            "subprocess.run",
                            return_value=_completed(returncode=0),
                        ) as mock_port_exit:
                            assert close_ssh_masters_for_port(2299) == 1
                        assert f'ControlPath="{resolved}"' in mock_port_exit.call_args.args[0]
                    finally:
                        srv.close()
                        resolved.unlink(missing_ok=True)
            finally:
                ro_parent.chmod(0o700)

    def test_cleanup_finds_fallback_tmpdir_socket_after_xdg_becomes_writable(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if os.geteuid() == 0:
            pytest.skip("chmod 0o500 remains writable as root")

        with tempfile.TemporaryDirectory(prefix="sbx-fb-", dir="/tmp") as td:
            root = Path(td)
            xdg_root = root / "rt"
            xdg_root.mkdir(mode=0o700)
            xdg_root.chmod(0o500)
            tmp_fallback = root / "t"
            tmp_fallback.mkdir(mode=0o700)

            try:
                monkeypatch.setenv("XDG_RUNTIME_DIR", str(xdg_root))
                monkeypatch.setenv("TMPDIR", str(tmp_fallback))

                client = GuestSshClient(
                    SshConfig(port=2298, known_hosts_file=tmp_path / "kh", multiplex=True)
                )
                fallback_sock = client._prepare_control_path()
                assert fallback_sock is not None
                assert fallback_sock.parent == tmp_fallback / f"simbox-ssh-{os.getuid()}"

                # Bind a real Unix socket in the TMPDIR fallback directory while XDG is unwritable.
                srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    srv.bind(str(fallback_sock))
                    srv.listen(1)

                    # Now XDG_RUNTIME_DIR becomes writable (and even gets its own simbox-ssh dir),
                    # so client.control_path resolves to XDG_RUNTIME_DIR/simbox-ssh instead!
                    xdg_root.chmod(0o700)
                    ensure_control_dir(xdg_root / "simbox-ssh")
                    assert client.control_path is not None
                    assert client.control_path.parent == xdg_root / "simbox-ssh"

                    # Both close_master() and close_ssh_masters_for_port() must STILL locate and
                    # close the TMPDIR fallback socket!
                    with patch(
                        "subprocess.run",
                        return_value=_completed(returncode=0),
                    ) as mock_close_master:
                        assert client.close_master() is True
                    assert f'ControlPath="{fallback_sock}"' in mock_close_master.call_args.args[0]

                    with patch(
                        "subprocess.run",
                        return_value=_completed(returncode=0),
                    ) as mock_close_port:
                        assert close_ssh_masters_for_port(2298) == 1
                    assert f'ControlPath="{fallback_sock}"' in mock_close_port.call_args.args[0]
                finally:
                    srv.close()
                    fallback_sock.unlink(missing_ok=True)
            finally:
                xdg_root.chmod(0o700)

    def test_missing_ssh_binary_raises_actionable_hint_in_all_exec_paths(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(
            SshConfig(port=2249, known_hosts_file=tmp_path / "kh", multiplex=False)
        )
        with (
            patch("subprocess.run", side_effect=FileNotFoundError("No ssh")),
            pytest.raises(SshError) as exc_run,
        ):
            client.run("true")
        assert "Install the OpenSSH client ('ssh'/'scp') on the host." in exc_run.value.hint

        with (
            patch("subprocess.run", side_effect=FileNotFoundError("No ssh")),
            pytest.raises(SshError) as exc_bytes,
        ):
            client.run_bytes("true")
        assert "Install the OpenSSH client ('ssh'/'scp') on the host." in exc_bytes.value.hint

        with (
            patch("subprocess.Popen", side_effect=FileNotFoundError("No ssh")),
            pytest.raises(SshError) as exc_stream,
        ):
            client.run_stream_stdin("true", lambda _fh: None)
        assert "Install the OpenSSH client ('ssh'/'scp') on the host." in exc_stream.value.hint

        with (
            patch("subprocess.Popen", side_effect=FileNotFoundError("No ssh")),
            pytest.raises(SshError) as exc_out_file,
        ):
            client.run_stdout_to_file("true", tmp_path / "missing-ssh.bin", max_bytes=1024)
        assert "Install the OpenSSH client ('ssh'/'scp') on the host." in exc_out_file.value.hint

    def test_run_stream_stdin_real_subprocess_no_deadlock_early_exit_and_timeout(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(
            SshConfig(port=2246, known_hosts_file=tmp_path / "kh", multiplex=False)
        )

        # 1. Stream 512 KiB stdin while child writes large stdout & stderr concurrently.
        py_echo = (
            "import sys; "
            "data = sys.stdin.buffer.read(); "
            "sys.stderr.write('e' * 131072); sys.stderr.flush(); "
            "sys.stdout.write(f'len={len(data)}\\n'); sys.stdout.flush()"
        )
        payload = b"A" * (512 * 1024)
        with patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_echo]):
            proc = client.run_stream_stdin("ignored", lambda fh: fh.write(payload), timeout=15.0)
        assert proc.stdout.strip() == f"len={len(payload)}"
        assert len(proc.stderr) == 131072

        # 2. Early exit causing BrokenPipeError reports child stderr as SshError.
        py_fail = "import sys; sys.stderr.write('auth denied\\n'); sys.exit(1)"
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_fail]),
            pytest.raises(SshError, match="auth denied"),
        ):
            client.run_stream_stdin(
                "ignored",
                lambda fh: fh.write(b"x" * (2 * 1024 * 1024)),
                timeout=10.0,
            )

        # 3. Timeout kills wedged child cleanly.
        py_hang = "import time; time.sleep(30)"
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_hang]),
            pytest.raises(SshError, match="timed out"),
        ):
            client.run_stream_stdin("ignored", lambda _fh: None, timeout=0.25)

        # 4. Child ignoring SIGTERM while writer blocks on >256 KiB pipe escalates to SIGKILL
        # promptly (< 2.5s) and leaves no zombie child (synchronized on readiness before timeout).
        pid_file = tmp_path / "sigign_child.pid"
        pid_tmp = tmp_path / "sigign_child.pid.tmp"
        py_sigign = (
            "import os, signal, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            f"with open({str(pid_tmp)!r}, 'w') as f:\n"
            "    f.write(str(os.getpid()))\n"
            f"os.replace({str(pid_tmp)!r}, {str(pid_file)!r})\n"
            "time.sleep(30)\n"
        )
        big_chunk = b"Z" * (512 * 1024)

        def write_large(fh: object) -> None:
            assert hasattr(fh, "write")
            # Synchronize on child readiness before blocking on the kernel pipe.
            ready_deadline = time.monotonic() + 2.0
            while not pid_file.is_file() and time.monotonic() < ready_deadline:
                time.sleep(0.01)
            # Write > 1 MiB in chunks so write(2) blocks once the 64 KiB kernel pipe fills.
            for _ in range(8):
                fh.write(big_chunk)  # type: ignore[attr-defined]
                fh.flush()  # type: ignore[attr-defined]

        t0 = time.monotonic()
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_sigign]),
            pytest.raises(SshError, match="timed out"),
        ):
            client.run_stream_stdin("ignored", write_large, timeout=0.5)
        elapsed = time.monotonic() - t0
        assert elapsed < 2.5, f"SIGTERM-ignoring streaming child took {elapsed:.2f}s to abort"

        assert pid_file.is_file()
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        # Must be reaped (not a zombie) and no longer alive.
        with pytest.raises(ChildProcessError):
            os.waitpid(child_pid, os.WNOHANG)
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)

        # 5. Immediate child exits 0 while a backgrounded grandchild keeps stdout open past the
        # deadline -> MUST raise timeout SshError rather than returning truncated stdout with rc=0!
        bg_pid_file = tmp_path / "bg_holder.pid"
        py_bg_stdout = (
            "import subprocess, sys\n"
            "sys.stdout.write('partial-output\\n')\n"
            "sys.stdout.flush()\n"
            "bg = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(5)'], "
            "stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=sys.stderr, "
            "close_fds=True)\n"
            f"with open({str(bg_pid_file)!r}, 'w') as f:\n"
            "    f.write(str(bg.pid))\n"
            "sys.exit(0)\n"
        )
        try:
            with (
                patch.object(
                    client, "build_ssh_argv", return_value=[sys.executable, "-c", py_bg_stdout]
                ),
                pytest.raises(SshError, match="timed out"),
            ):
                client.run_stream_stdin("ignored", lambda _fh: None, timeout=0.35)
        finally:
            if bg_pid_file.is_file():
                bg_pid = int(bg_pid_file.read_text(encoding="utf-8").strip())
                with contextlib.suppress(OSError):
                    os.kill(bg_pid, 9)

    def test_run_stdout_to_file_deadline_sigkill_stderr_cap_exact_max_bytes_and_atomic_staging(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(
            SshConfig(port=2253, known_hosts_file=tmp_path / "kh", multiplex=False)
        )

        # (a) Background grandchild holding stdout open after child exits 0 -> times out promptly
        # without hanging, preserving pre-existing dest_path and cleaning up staging files.
        existing = tmp_path / "existing.bin"
        existing.write_bytes(b"original-content")
        bg_pid_file = tmp_path / "out_bg_holder.pid"
        py_bg_stdout = (
            "import subprocess, sys\n"
            "sys.stdout.buffer.write(b'partial')\n"
            "sys.stdout.buffer.flush()\n"
            "bg = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'], "
            "stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=sys.stderr, "
            "close_fds=True)\n"
            f"with open({str(bg_pid_file)!r}, 'w') as f:\n"
            "    f.write(str(bg.pid))\n"
            "sys.exit(0)\n"
        )
        t0 = time.monotonic()
        try:
            with (
                patch.object(
                    client, "build_ssh_argv", return_value=[sys.executable, "-c", py_bg_stdout]
                ),
                pytest.raises(SshError, match="timed out"),
            ):
                client.run_stdout_to_file("ignored", existing, max_bytes=4096, timeout=0.3)
        finally:
            if bg_pid_file.is_file():
                bg_pid = int(bg_pid_file.read_text(encoding="utf-8").strip())
                with contextlib.suppress(OSError):
                    os.kill(bg_pid, 9)
        assert time.monotonic() - t0 < 2.0
        assert existing.read_bytes() == b"original-content"
        assert list(tmp_path.glob(".simbox-out-*.tmp")) == []

        # (b) SIGTERM-ignoring child stalling on stdout -> killed promptly via SIGKILL and reaped,
        # synchronized on child readiness so interpreter startup latency cannot eat the timeout.
        pid_file = tmp_path / "out_sigign.pid"
        pid_tmp = tmp_path / "out_sigign.pid.tmp"
        py_sigign = (
            "import os, signal, sys, time\n"
            "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
            "sys.stdout.buffer.write(b'hello')\n"
            "sys.stdout.buffer.flush()\n"
            f"with open({str(pid_tmp)!r}, 'w') as f:\n"
            "    f.write(str(os.getpid()))\n"
            f"os.replace({str(pid_tmp)!r}, {str(pid_file)!r})\n"
            "time.sleep(30)\n"
        )
        real_popen = subprocess.Popen
        real_monotonic = time.monotonic
        clock_shift = {"delta": 0.0}

        def shifted_monotonic() -> float:
            return real_monotonic() - clock_shift["delta"]

        def wait_ready_popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
            launch_t0 = real_monotonic()
            proc = real_popen(*args, **kwargs)  # type: ignore[call-overload]
            ready_deadline = launch_t0 + 5.0
            while not pid_file.is_file() and proc.poll() is None:
                if real_monotonic() >= ready_deadline:
                    break
                time.sleep(0.01)
            clock_shift["delta"] += real_monotonic() - launch_t0
            return proc

        t0_shifted = shifted_monotonic()
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_sigign]),
            patch("subprocess.Popen", side_effect=wait_ready_popen),
            patch("simbox.iphone.time.monotonic", side_effect=shifted_monotonic),
            pytest.raises(SshError, match="timed out"),
        ):
            client.run_stdout_to_file("ignored", existing, max_bytes=4096, timeout=0.35)
        elapsed = shifted_monotonic() - t0_shifted
        assert elapsed < 2.5, f"SIGTERM-ignoring stdout child took {elapsed:.2f}s to abort"
        assert existing.read_bytes() == b"original-content"
        assert pid_file.is_file()
        child_pid = int(pid_file.read_text(encoding="utf-8").strip())
        with pytest.raises(ChildProcessError):
            os.waitpid(child_pid, os.WNOHANG)
        with pytest.raises(ProcessLookupError):
            os.kill(child_pid, 0)

        # (c) >64 KiB stderr spam neither deadlocks (rc=0) nor exceeds the 64 KiB stderr cap (rc=1).
        py_stderr_ok = (
            "import sys\n"
            "sys.stderr.buffer.write(b'E' * (256 * 1024))\n"
            "sys.stderr.buffer.flush()\n"
            "sys.stdout.buffer.write(b'good-payload')\n"
            "sys.stdout.buffer.flush()\n"
        )
        stderr_out = tmp_path / "stderr_ok.bin"
        with patch.object(
            client, "build_ssh_argv", return_value=[sys.executable, "-c", py_stderr_ok]
        ):
            written = client.run_stdout_to_file("ignored", stderr_out, max_bytes=4096, timeout=10.0)
        assert written == len(b"good-payload")
        assert stderr_out.read_bytes() == b"good-payload"

        py_stderr_fail = (
            "import sys\n"
            "sys.stderr.buffer.write(b'E' * (256 * 1024))\n"
            "sys.stderr.buffer.flush()\n"
            "sys.stdout.buffer.write(b'new-data')\n"
            "sys.stdout.buffer.flush()\n"
            "sys.exit(1)\n"
        )
        with (
            patch.object(
                client, "build_ssh_argv", return_value=[sys.executable, "-c", py_stderr_fail]
            ),
            pytest.raises(SshError) as exc_fail,
        ):
            client.run_stdout_to_file("ignored", existing, max_bytes=4096, timeout=10.0)
        assert len(str(exc_fail.value)) <= (64 * 1024) + 256
        assert existing.read_bytes() == b"original-content"

        # (d) Small max_bytes (32) where child writes 33 bytes then stalls -> trips IMMEDIATELY!
        py_33_stall = (
            "import sys, time\n"
            "sys.stdout.buffer.write(b'X' * 33)\n"
            "sys.stdout.buffer.flush()\n"
            "time.sleep(30)\n"
        )
        t0 = time.monotonic()
        with (
            patch.object(
                client, "build_ssh_argv", return_value=[sys.executable, "-c", py_33_stall]
            ),
            pytest.raises(SshError, match="exceeded maximum size of 32 bytes"),
        ):
            client.run_stdout_to_file("ignored", existing, max_bytes=32, timeout=10.0)
        assert time.monotonic() - t0 < 2.0
        assert existing.read_bytes() == b"original-content"
        assert list(tmp_path.glob(".simbox-out-*.tmp")) == []

        # (e) Missing ssh binary also leaves existing dest untouched and cleans up temp file.
        with (
            patch("subprocess.Popen", side_effect=FileNotFoundError("No ssh")),
            pytest.raises(SshError, match="Failed to run"),
        ):
            client.run_stdout_to_file("ignored", existing, max_bytes=4096, timeout=5.0)
        assert existing.read_bytes() == b"original-content"
        assert list(tmp_path.glob(".simbox-out-*.tmp")) == []

        # (f) Pre-existing FIFO, symlink (valid & dangling), and directory rejected without blocking
        # or invoking subprocess.Popen.
        fifo_path = tmp_path / "dest.fifo"
        os.mkfifo(fifo_path)
        real_target = tmp_path / "real.bin"
        real_target.write_bytes(b"real-target")
        link_path = tmp_path / "dest-link.bin"
        link_path.symlink_to(real_target)
        dangling_link = tmp_path / "dest-dangling.bin"
        dangling_link.symlink_to(tmp_path / "nonexistent-target.bin")
        dir_dest = tmp_path / "dest-dir"
        dir_dest.mkdir()

        with patch("subprocess.Popen") as mock_popen:
            with pytest.raises(SshError, match="not a regular file"):
                client.run_stdout_to_file("ignored", fifo_path, max_bytes=1024, timeout=2.0)
            with pytest.raises(SshError, match="must not be a symlink"):
                client.run_stdout_to_file("ignored", link_path, max_bytes=1024, timeout=2.0)
            with pytest.raises(SshError, match="must not be a symlink"):
                client.run_stdout_to_file("ignored", dangling_link, max_bytes=1024, timeout=2.0)
            with pytest.raises(SshError, match="not a regular file"):
                client.run_stdout_to_file("ignored", dir_dest, max_bytes=1024, timeout=2.0)
            mock_popen.assert_not_called()
        assert real_target.read_bytes() == b"real-target"

        # (g) Tilde expansion and missing parent directory creation work atomically.
        py_ok = "import sys; sys.stdout.buffer.write(b'tilde-ok')"
        with (
            patch.dict(os.environ, {"HOME": str(tmp_path)}),
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_ok]),
        ):
            nbytes = client.run_stdout_to_file(
                "ignored", Path("~/sub/tilde-out.bin"), max_bytes=1024, timeout=5.0
            )
        assert nbytes == len(b"tilde-ok")
        assert (tmp_path / "sub" / "tilde-out.bin").read_bytes() == b"tilde-ok"

    def test_streaming_timeout_with_grandchild_holding_pipes_leaks_zero_threads_and_fds(
        self, tmp_path: Path
    ) -> None:
        client = GuestSshClient(
            SshConfig(port=2254, known_hosts_file=tmp_path / "kh", multiplex=False)
        )
        real_popen = subprocess.Popen
        real_monotonic = time.monotonic

        def _make_sync_hooks(
            pid_file: Path,
        ) -> tuple[object, object]:
            clock_shift = {"delta": 0.0}

            def shifted_monotonic() -> float:
                return real_monotonic() - clock_shift["delta"]

            def wait_ready_popen(*args: object, **kwargs: object) -> subprocess.Popen[bytes]:
                launch_t0 = real_monotonic()
                proc = real_popen(*args, **kwargs)  # type: ignore[call-overload]
                ready_deadline = launch_t0 + 5.0
                while not (pid_file.is_file() and proc.poll() is not None):
                    if real_monotonic() >= ready_deadline:
                        break
                    time.sleep(0.01)
                clock_shift["delta"] += real_monotonic() - launch_t0
                return proc

            return wait_ready_popen, shifted_monotonic

        # 1. run_stdout_to_file: child writes stdout & exits 0 while a grandchild keeps stderr open
        # -> times out cleanly and stops t_err without leaking any thread or pipe/selector FD
        # EVEN WHILE the grandchild is still alive!
        dest = tmp_path / "stderr_holder_out.bin"
        dest.write_bytes(b"keep-me")
        bg_err_pid_file = tmp_path / "bg_stderr_holder.pid"
        bg_err_pid_tmp = tmp_path / "bg_stderr_holder.pid.tmp"
        py_bg_stderr = (
            "import os, subprocess, sys\n"
            "sys.stdout.buffer.write(b'ok-stdout')\n"
            "sys.stdout.buffer.flush()\n"
            "bg = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'], "
            "stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=sys.stderr, "
            "close_fds=True)\n"
            f"with open({str(bg_err_pid_tmp)!r}, 'w') as f:\n"
            "    f.write(str(bg.pid))\n"
            f"os.replace({str(bg_err_pid_tmp)!r}, {str(bg_err_pid_file)!r})\n"
            "sys.exit(0)\n"
        )
        wait_err_popen, shifted_err_monotonic = _make_sync_hooks(bg_err_pid_file)
        fds_before = len(os.listdir("/proc/self/fd"))
        threads_before = threading.active_count()
        try:
            with (
                patch.object(
                    client, "build_ssh_argv", return_value=[sys.executable, "-c", py_bg_stderr]
                ),
                patch("subprocess.Popen", side_effect=wait_err_popen),
                patch("simbox.iphone.time.monotonic", side_effect=shifted_err_monotonic),
                pytest.raises(SshError, match="timed out"),
            ):
                client.run_stdout_to_file("ignored", dest, max_bytes=4096, timeout=0.25)

            assert bg_err_pid_file.is_file()
            bg_err_pid = int(bg_err_pid_file.read_text(encoding="utf-8").strip())
            os.kill(bg_err_pid, 0)  # Prove grandchild is still alive holding stderr open.
            assert threading.active_count() == threads_before
            assert len(os.listdir("/proc/self/fd")) == fds_before
            assert dest.read_bytes() == b"keep-me"
        finally:
            if bg_err_pid_file.is_file():
                with contextlib.suppress(OSError, ValueError):
                    bg_pid = int(bg_err_pid_file.read_text(encoding="utf-8").strip())
                    os.kill(bg_pid, 9)

        # 2. run_stream_stdin: child exits 0 while a grandchild keeps BOTH stdout and stderr open
        # -> times out cleanly and stops BOTH t_out & t_err with zero leaked threads or FDs
        # EVEN WHILE the grandchild is still alive!
        bg_both_pid_file = tmp_path / "bg_both_holder.pid"
        bg_both_pid_tmp = tmp_path / "bg_both_holder.pid.tmp"
        py_bg_both = (
            "import os, subprocess, sys\n"
            "sys.stdout.write('partial-out\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stderr.write('partial-err\\n')\n"
            "sys.stderr.flush()\n"
            "bg = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(15)'], "
            "stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=sys.stderr, "
            "close_fds=True)\n"
            f"with open({str(bg_both_pid_tmp)!r}, 'w') as f:\n"
            "    f.write(str(bg.pid))\n"
            f"os.replace({str(bg_both_pid_tmp)!r}, {str(bg_both_pid_file)!r})\n"
            "sys.exit(0)\n"
        )
        wait_both_popen, shifted_both_monotonic = _make_sync_hooks(bg_both_pid_file)
        fds_before = len(os.listdir("/proc/self/fd"))
        threads_before = threading.active_count()
        try:
            with (
                patch.object(
                    client, "build_ssh_argv", return_value=[sys.executable, "-c", py_bg_both]
                ),
                patch("subprocess.Popen", side_effect=wait_both_popen),
                patch("simbox.iphone.time.monotonic", side_effect=shifted_both_monotonic),
                pytest.raises(SshError, match="timed out"),
            ):
                client.run_stream_stdin("ignored", lambda _fh: None, timeout=0.25)

            assert bg_both_pid_file.is_file()
            bg_both_pid = int(bg_both_pid_file.read_text(encoding="utf-8").strip())
            os.kill(bg_both_pid, 0)  # Prove grandchild is still alive holding pipes open.
            assert threading.active_count() == threads_before
            assert len(os.listdir("/proc/self/fd")) == fds_before
        finally:
            if bg_both_pid_file.is_file():
                with contextlib.suppress(OSError, ValueError):
                    bg_pid = int(bg_both_pid_file.read_text(encoding="utf-8").strip())
                    os.kill(bg_pid, 9)

        # 3. Selector/pipe reader setup error must raise SshError rather than returning empty stdout
        #    with rc == 0.
        py_short = "import sys; sys.stdout.write('must-not-lose\\n'); sys.stdout.flush()"
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", py_short]),
            patch(
                "selectors.DefaultSelector",
                side_effect=OSError("EMFILE: too many open files"),
            ),
            pytest.raises(SshError, match="failed while reading process output"),
        ):
            client.run_stream_stdin("ignored", lambda _fh: None, timeout=5.0)


@pytest.mark.parametrize("code", [-9, 1, 255])
def test_inconclusive_control_check_retains_socket(tmp_path: Path, code: int) -> None:
    client = GuestSshClient(SshConfig(known_hosts_file=tmp_path / "kh"))
    path = client.control_path
    assert path is not None
    ensure_control_dir(path.parent)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as srv:
        srv.bind(str(path))
        srv.listen(1)
        try:
            with patch(
                "subprocess.run",
                return_value=_completed(returncode=code, stderr="permission denied"),
            ):
                assert not client._recover_stale_control_socket()
                assert not close_or_unlink_control_socket(path, target="user@localhost")
            assert path.is_socket()
        finally:
            path.unlink(missing_ok=True)


def test_scp_paths_translate_missing_user(monkeypatch: pytest.MonkeyPatch) -> None:
    client = GuestSshClient(SshConfig(multiplex=False))
    path = Path("~missing-user/app")
    monkeypatch.setattr(Path, "expanduser", MagicMock(side_effect=RuntimeError("missing account")))
    for operation in (client.build_scp_from_guest_argv, client.copy_from_guest):
        with pytest.raises(SshError, match="local path"):
            operation("/tmp/file", path)
    for upload in (client.build_scp_to_guest_argv, client.copy_to_guest):
        with pytest.raises(SshError, match="local path"):
            upload(path, "/tmp/file")


@pytest.mark.parametrize("zone", ["eth0#comment", "a%h", "a:1", "a]", "a$HOME", 'a"b', "a\\b"])
def test_scoped_ipv6_is_literal_in_ssh_config(zone: str) -> None:
    with pytest.raises(SshError, match="Invalid SSH host"):
        SshConfig(host=f"fe80::1%{zone}")
    config = SshConfig(host="fe80::1%eth0")
    assert "HostName fe80::1%%eth0" in render_ssh_config_entry("vm", config)
    assert "simbox@fe80::1%eth0" in GuestSshClient(config).build_ssh_argv("true")


def test_upload_deadline_when_descendant_retains_stdin(tmp_path: Path) -> None:
    # Keep an inherited reader open in the test itself, so a blocked upload has
    # no dependency on process scheduling or a sleeping background process.
    client = GuestSshClient(SshConfig(multiplex=False, known_hosts_file=tmp_path / "kh"))
    real_popen = subprocess.Popen
    retained: list[int] = []

    def spawn(argv: list[str], **kwargs: object) -> subprocess.Popen[bytes]:
        read_fd, write_fd = os.pipe()
        retained.append(read_fd)
        kwargs["stdin"] = read_fd
        process = real_popen(argv, **kwargs)  # type: ignore[call-overload]
        process.stdin = os.fdopen(write_fd, "wb")
        return process

    try:
        with (
            patch.object(client, "build_ssh_argv", return_value=[sys.executable, "-c", "pass"]),
            patch("subprocess.Popen", side_effect=spawn),
            pytest.raises(SshError, match="timed out"),
        ):
            client.run_stream_stdin(
                "ignored", lambda stream: stream.write(b"x" * 2**21), timeout=0.15
            )
    finally:
        for fd in retained:
            os.close(fd)

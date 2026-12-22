mod common;
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, BufReader, Write},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn server(root: &Path) -> io::Result<Child> {
    server_with_stderr(root, false)
}

fn server_with_stderr(root: &Path, merge: bool) -> io::Result<Child> {
    let binary = env!("CARGO_BIN_EXE_simbox");
    let mut command = if merge {
        // Reproduce an MCP launcher redirecting stderr to its stdout pipe.
        let mut shell = Command::new("/bin/sh");
        shell.args(["-c", r#"exec "$1" mcp 2>&1"#, "sh", binary]);
        shell
    } else {
        let mut command = Command::new(binary);
        command.arg("mcp");
        command
    };
    let mut child = command
        .current_dir(root)
        .env_clear()
        .env("HOME", root)
        .env("PATH", root)
        .env("LC_ALL", "C")
        .env("SIMBOX_HOME", root.join("state"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let input = child
        .stdin
        .as_mut()
        .ok_or_else(|| io::Error::other("missing stdin"))?;
    writeln!(input, r#"{{"jsonrpc":"2.0","method":"initialize","id":0}}"#)?;
    writeln!(
        input,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )?;
    let stdout = child
        .stdout
        .as_mut()
        .ok_or_else(|| io::Error::other("missing stdout"))?;
    assert_eq!(common::reply(&mut BufReader::new(stdout))?["id"], 0);
    Ok(child)
}

fn call(id: impl Into<Value>, name: &str, args: Value) -> Value {
    json!({"jsonrpc":"2.0","method":"tools/call","id":id.into(),"params":{"name":name,"arguments":args}})
}

fn responses(child: Child) -> io::Result<Vec<Value>> {
    let output = child.wait_with_output()?;
    assert!(output.status.success());
    let rows = output
        .stdout
        .split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(serde_json::from_slice::<Value>)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[test]
fn oversize_blanks_and_invalid_shrink_do_not_desynchronize_stdio() -> TestResult {
    let root = tempfile::tempdir()?;
    let mut child = server(root.path())?;
    let input = child.stdin.as_mut().unwrap();
    for _ in 0..512 {
        input.write_all(&[b'x'; 8192])?;
    }
    input.write_all(b"\n\n \t\r\n\xff\n")?;
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut rows = vec![common::reply(&mut output)?, common::reply(&mut output)?];
    for (id, cmd, retries) in [
        (1, json!([]), 1),
        (2, json!(["true"]), 0),
        (3, json!(["true"]), 11),
        (4, json!([" "]), 1),
    ] {
        writeln!(
            input,
            "{}",
            call(
                id,
                "simbox_shrink",
                json!({"trace":"missing","cmd":cmd,"retries":retries})
            )
        )?;
        rows.push(common::reply(&mut output)?);
    }
    write!(input, r#"{{"jsonrpc":"2.0","method":"ping","id":5}}"#)?;
    drop(child.stdin.take());
    rows.push(common::reply(&mut output)?);
    assert!(child.wait()?.success());
    assert_eq!(rows.len(), 7);
    assert_eq!(rows[0]["error"]["code"], -32600);
    assert_eq!(rows[1]["error"]["code"], -32700);
    for row in &rows[2..6] {
        assert_eq!(row["error"]["code"], -32602, "{row}");
    }
    assert_eq!(rows[6]["id"], 5);
    Ok(())
}

#[test]
fn world_fork_keeps_digest_only_schema() -> TestResult {
    let root = tempfile::tempdir()?;
    let mut child = server(root.path())?;
    let input = child.stdin.as_mut().unwrap();
    let path = format!("{}.simworld", "0".repeat(64));
    writeln!(
        input,
        "{}",
        call(1, "world_fork", json!({"digest":path,"label":"test"}))
    )?;
    drop(child.stdin.take());
    let row = common::reply(&mut BufReader::new(child.stdout.take().unwrap()))?;
    assert!(child.wait()?.success());
    assert_eq!(row["result"]["isError"], true);
    assert!(
        row["result"]["structuredContent"]["error"]
            .as_str()
            .unwrap()
            .contains("SHA-256")
    );
    Ok(())
}

#[test]
fn parent_components_are_refused_before_io_or_device_admission() -> TestResult {
    let root = tempfile::tempdir()?;
    let mut child = server(root.path())?;
    let input = child.stdin.as_mut().unwrap();
    let bad = "a/../b";
    let mut calls = vec![
        ("world_snap", json!({"world":bad})),
        ("world_fork", json!({"label":bad,"digest":"0".repeat(64)})),
        ("simbox_diff", json!({"world_a":bad,"world_b":"b"})),
        ("simbox_diff", json!({"world_a":"a","world_b":bad})),
        ("simbox_verify", json!({"spec":bad,"world":"w"})),
        ("simbox_verify", json!({"spec":"s","world":bad})),
        (
            "simbox_verify",
            json!({"spec":"s","world":"w","before":bad}),
        ),
        (
            "simbox_equiv",
            json!({"from":bad,"old":["true"],"new":["true"]}),
        ),
        (
            "simbox_equiv",
            json!({"from":"w","spec":bad,"old":["true"],"new":["true"]}),
        ),
        (
            "simbox_equiv",
            json!({"from":"w","old":[bad],"new":["true"]}),
        ),
        (
            "simbox_equiv",
            json!({"from":"w","old":["true"],"new":[bad]}),
        ),
        (
            "simbox_equiv",
            json!({"from":"w","old":["cat",bad],"new":["true"]}),
        ),
        ("simbox_shrink", json!({"trace":bad,"cmd":["true"]})),
        ("simbox_shrink", json!({"trace":"trace","cmd":[bad]})),
        ("simbox_bisect", json!({"history":bad,"spec":"s"})),
        ("simbox_bisect", json!({"history":"h","spec":bad})),
    ];
    let identity = json!({"kind":"x86_sim","device_name":"Phone","uuid":"11111111-2222-4333-8444-555555555555","device_dir":"/a/../b"});
    calls.extend([
        (
            "driver_capture",
            json!({"identity":identity,"bundle_id":"org.test"}),
        ),
        (
            "driver_restore",
            json!({"identity":identity,"bundle_id":"org.test","snapshot_digest":"0".repeat(64)}),
        ),
        ("driver_teardown", json!({"identity":identity})),
        ("driver_reconcile", json!({"identity":identity})),
    ]);
    let mut output = BufReader::new(child.stdout.take().unwrap());
    for (i, (name, args)) in calls.into_iter().enumerate() {
        writeln!(input, "{}", call(i + 1, name, args))?;
        let row = common::reply(&mut output)?;
        assert_eq!(row["result"]["isError"], true, "{row}");
        assert!(
            row["result"]["structuredContent"]["error"]
                .as_str()
                .unwrap()
                .contains("parent components"),
            "{row}"
        );
    }
    drop(child.stdin.take());
    assert!(child.wait()?.success());
    assert!(!root.path().join("state").exists());
    Ok(())
}

#[test]
fn bisect_checks_embedded_paths_before_resolving_the_checkpoint() -> TestResult {
    let root = tempfile::tempdir()?;
    let starter = simbox_verify::spec::init_spec(&root.path().join("test.simspec"))?;
    let mut child = server(root.path())?;
    for (id, checkpoint, world) in [(1, "../checkpoint", "world"), (2, "missing", "../world")] {
        let history = format!("history-{id}.json");
        fs::write(root.path().join(&history), json!({
            "checkpoint":checkpoint,"checkpoint_sha256":"0".repeat(64),"spec_sha256":starter.spec_sha256,
            "revisions":[{"revision":"one","artifact_sha256":"0".repeat(64),"world":world}]
        }).to_string())?;
        writeln!(
            child.stdin.as_mut().unwrap(),
            "{}",
            call(
                id,
                "simbox_bisect",
                json!({"history":history,"spec":"test.simspec"})
            )
        )?;
    }
    let rows = responses(child)?;
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(
            row["result"]["structuredContent"]["error"],
            "use a path without parent components"
        );
    }
    Ok(())
}

#[test]
fn pinned_parse_errors_have_locations_without_source_lines() -> TestResult {
    let root = tempfile::tempdir()?;
    let spec = root.path().join("bad");
    fs::write(&spec, "# header\nPRIVATE_CANARY\n")?;
    fs::write(
        root.path().join("bad.sha256"),
        simbox_verify::file_sha256(&spec)?,
    )?;
    for world in ["left", "right"] {
        fs::create_dir(root.path().join(world))?;
        fs::copy(&spec, root.path().join(world).join("config.toml"))?;
    }
    let mut child = server(root.path())?;
    let input = child.stdin.as_mut().unwrap();
    for (id, name, args) in [
        (
            4,
            "simbox_diff",
            json!({"world_a":"left","world_b":"right"}),
        ),
        (1, "simbox_verify", json!({"spec":"bad","world":"w"})),
        (2, "simbox_bisect", json!({"spec":"bad","history":"h"})),
        (
            3,
            "simbox_equiv",
            json!({"spec":"bad","from":"w","old":["true"],"new":["true"]}),
        ),
    ] {
        writeln!(input, "{}", call(id, name, args))?;
    }
    let rows = responses(child)?;
    assert_eq!(rows.len(), 4);
    for row in rows {
        assert!(!row.to_string().contains("PRIVATE_CANARY"));
        assert!(
            row["result"]["structuredContent"]["error"]
                .as_str()
                .unwrap()
                .contains("line 2, column"),
            "{row}"
        );
    }
    Ok(())
}

#[test]
fn identity_schemas_match_serde_for_all_four_operations() -> TestResult {
    use simbox_verify::session::drivers::DeviceIdentity;
    let root = tempfile::tempdir()?;
    let mut child = server(root.path())?;
    writeln!(
        child.stdin.as_mut().unwrap(),
        r#"{{"jsonrpc":"2.0","method":"tools/list","id":1}}"#
    )?;
    let rows = responses(child)?;
    let tools = rows[0]["result"]["tools"].as_array().unwrap();
    for name in [
        "driver_capture",
        "driver_restore",
        "driver_teardown",
        "driver_reconcile",
    ] {
        let tool = tools.iter().find(|t| t["name"] == name).unwrap();
        let variants = tool["inputSchema"]["properties"]["identity"]["oneOf"]
            .as_array()
            .unwrap();
        assert_eq!(variants.len(), 3);
        for example in [
            json!({"kind":"android","avd_name":"Pixel","serial":"emulator-5554","transport_id":"3"}),
            json!({"kind":"x86_sim","device_name":"Phone","uuid":"11111111-2222-4333-8444-555555555555","device_dir":"/devices/phone"}),
            json!({"kind":"core_simulator","device_name":"Phone","udid":"11111111-2222-4333-8444-555555555555"}),
        ] {
            serde_json::from_value::<DeviceIdentity>(example.clone())?;
            let variant = variants
                .iter()
                .find(|s| s["properties"]["kind"]["const"] == example["kind"])
                .unwrap();
            assert_eq!(variant["additionalProperties"], false);
            let fields = example.as_object().unwrap();
            assert_eq!(
                variant["properties"].as_object().unwrap().len(),
                fields.len()
            );
            for field in fields.keys() {
                assert!(variant["properties"].get(field).is_some());
                let mut partial = example.clone();
                partial.as_object_mut().unwrap().remove(field);
                assert_eq!(
                    variant["required"]
                        .as_array()
                        .unwrap()
                        .contains(&json!(field)),
                    serde_json::from_value::<DeviceIdentity>(partial).is_err(),
                    "{name} {field}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn serde_diagnostics_never_publish_keys_or_values() -> TestResult {
    let root = tempfile::tempdir()?;
    for (source, category) in [
        ("PRIVATE_CANARY = 1", "unknown field"),
        (
            "invariants = [{kind = 'PRIVATE_CANARY'}]",
            "world_converged",
        ),
        ("version = 'PRIVATE_CANARY'", "invalid type"),
    ] {
        let spec = root.path().join("bad");
        fs::write(&spec, format!("# header\n{source}\n"))?;
        let digest = simbox_verify::file_sha256(&spec)?;
        let mut child = server(root.path())?;
        for (id, name, args) in [
            (
                1,
                "simbox_verify",
                json!({"spec":"bad","spec_sha256":digest,"world":"world"}),
            ),
            (
                2,
                "simbox_bisect",
                json!({"spec":"bad","spec_sha256":digest,"history":"history"}),
            ),
        ] {
            writeln!(child.stdin.as_mut().unwrap(), "{}", call(id, name, args))?;
        }
        let rows = responses(child)?;
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert!(!row.to_string().contains("PRIVATE_CANARY"), "{row}");
            let message = row["result"]["structuredContent"]["error"]
                .as_str()
                .unwrap();
            assert!(
                message.contains("line 2, column") && message.contains(category),
                "{message}"
            );
        }
    }
    Ok(())
}

fn wait_until(mut ready: impl FnMut() -> bool) -> io::Result<()> {
    let start = Instant::now();
    while !ready() {
        if start.elapsed() > Duration::from_secs(5) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "condition not reached",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    }
    Ok(())
}

fn cancel(id: &Value) -> Value {
    json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":id}})
}

fn assert_ping(mut child: Child) -> TestResult {
    writeln!(
        child.stdin.as_mut().ok_or("missing stdin")?,
        r#"{{"jsonrpc":"2.0","method":"ping","id":9}}"#
    )?;
    assert_eq!(
        responses(child)?,
        vec![json!({"jsonrpc":"2.0","id":9,"result":{}})]
    );
    Ok(())
}

fn running(pid: u32) -> io::Result<bool> {
    // The orphaned descendant may be a zombie until init collects it.
    let output = Command::new("ps")
        .env("LC_ALL", "C")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()?;
    assert!(output.status.success() || output.status.code() == Some(1));
    let state = String::from_utf8_lossy(&output.stdout);
    Ok(!state.trim().is_empty() && !state.trim().starts_with('Z'))
}

fn running_shrink(
    root: &Path,
    merge_stderr: bool,
) -> Result<(Child, u32), Box<dyn std::error::Error>> {
    fs::write(root.join("trace"), "[1]")?;
    let ready = root.join("ready");
    let cmd = json!([
        "/bin/sh",
        "-c",
        r#"echo "$$" > "$1.tmp" && /bin/mv "$1.tmp" "$1"; exec /bin/sleep 15"#,
        "sh",
        ready
    ]);
    let mut child = server_with_stderr(root, merge_stderr)?;
    let input = child.stdin.as_mut().ok_or("missing stdin")?;
    writeln!(
        input,
        "{}",
        call(1, "simbox_shrink", json!({"trace":"trace", "cmd":cmd}))
    )?;
    wait_until(|| ready.exists())?;
    let pid = fs::read_to_string(ready)?.trim().parse()?;
    assert!(running(pid)?);
    Ok((child, pid))
}

fn ping(id: impl Into<Value>) -> Value {
    json!({"jsonrpc":"2.0","method":"ping","id":id.into()})
}

fn fill_queue(child: &mut Child, root: &Path) -> TestResult {
    let input = child.stdin.as_mut().ok_or("missing stdin")?;
    // A queued mutation gives us observable evidence of any later dispatch.
    let cmd = json!(["/usr/bin/touch", root.join("unexpected")]);
    writeln!(
        input,
        "{}",
        call(2, "simbox_shrink", json!({"trace":"trace", "cmd":cmd}))
    )?;
    for id in 3..6 {
        writeln!(input, "{}", ping(id))?;
    }
    Ok(())
}

fn block_writer(child: &mut Child) -> TestResult {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    writeln!(
        child.stdin.as_mut().ok_or("missing stdin")?,
        "{}",
        ping("x".repeat(512 * 1024))
    )?;
    // Wait for a partial frame without consuming any of it.
    let mut fds = [PollFd::new(
        child.stdout.as_ref().ok_or("missing stdout")?,
        PollFlags::IN,
    )];
    assert_eq!(
        poll(
            &mut fds,
            Some(&Timespec {
                tv_sec: 3,
                tv_nsec: 0
            })
        )?,
        1
    );
    assert!(fds[0].revents().contains(PollFlags::IN));
    Ok(())
}

fn assert_shutdown(mut child: Child, pid: u32, root: &Path) -> TestResult {
    // Keep stdin open and do not drain stdout, even while waiting for exit.
    let started = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if started.elapsed() > Duration::from_secs(3) {
            drop(child.stdout.take());
            drop(child.stdin.take());
            let _ = child.wait();
            return Err("MCP server did not shut down after output failure".into());
        }
        thread::sleep(Duration::from_millis(10));
    };
    assert_eq!(status.code(), Some(2));
    assert!(!running(pid)?);
    assert!(!root.join("unexpected").exists());
    Ok(())
}

#[test]
fn exhausted_reply_queue_exits_with_stdout_unread() -> TestResult {
    for merge_stderr in [false, true] {
        let root = tempfile::tempdir()?;
        let (mut child, pid) = running_shrink(root.path(), merge_stderr)?;
        fill_queue(&mut child, root.path())?;
        block_writer(&mut child)?;
        // Four overload replies fill the writer queue. The fifth aborts.
        for id in 6..11 {
            writeln!(child.stdin.as_mut().ok_or("missing stdin")?, "{}", ping(id))?;
        }
        assert_shutdown(child, pid, root.path())?;
    }
    Ok(())
}

#[test]
fn broken_stdout_cancels_active_work_without_dispatching_queued_mutation() -> TestResult {
    for blocked in [true, false] {
        let root = tempfile::tempdir()?;
        let (mut child, pid) = running_shrink(root.path(), false)?;
        fill_queue(&mut child, root.path())?;
        if blocked {
            block_writer(&mut child)?;
        }
        drop(child.stdout.take());
        assert_shutdown(child, pid, root.path())?;
    }
    Ok(())
}

#[test]
fn disconnect_before_first_tool_call_exits_with_stdin_open() -> TestResult {
    let root = tempfile::tempdir()?;
    let mut child = server(root.path())?;
    drop(child.stdout.take());
    let stopped = wait_until(|| matches!(child.try_wait(), Ok(Some(_))));
    drop(child.stdin.take());
    let status = child.wait()?;
    stopped?;
    assert_eq!(status.code(), Some(2));
    Ok(())
}

#[test]
fn disconnected_idle_writer_wakes_reader_and_executor() -> TestResult {
    let root = tempfile::tempdir()?;
    let mut child = server(root.path())?;
    let request = call(1, "simbox_shrink", json!({"trace":"trace","cmd":[]}));
    writeln!(child.stdin.as_mut().ok_or("missing stdin")?, "{request}")?;
    let mut output = BufReader::new(child.stdout.take().ok_or("missing stdout")?);
    assert_eq!(common::reply(&mut output)?["id"], 1);
    drop(output);
    wait_until(|| matches!(child.try_wait(), Ok(Some(_))))?;
    assert_eq!(child.wait()?.code(), Some(2));
    Ok(())
}

#[test]
fn shared_stdio_socket_restores_original_flags_after_input_eof() -> TestResult {
    use rustix::fs::{OFlags, fcntl_getfl};
    use std::{
        net::Shutdown,
        os::{fd::OwnedFd, unix::net::UnixStream},
    };
    let root = tempfile::tempdir()?;
    let (mut peer, socket) = UnixStream::pair()?;
    let initial = fcntl_getfl(&socket)?;
    peer.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut child = Command::new(env!("CARGO_BIN_EXE_simbox"))
        .arg("mcp")
        .current_dir(root.path())
        .env_clear()
        .env("SIMBOX_HOME", root.path().join("state"))
        .stdin(OwnedFd::from(socket.try_clone()?))
        .stdout(OwnedFd::from(socket.try_clone()?))
        .spawn()?;
    writeln!(peer, r#"{{"jsonrpc":"2.0","method":"initialize","id":0}}"#)?;
    writeln!(
        peer,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )?;
    writeln!(
        peer,
        "{}",
        call(1, "simbox_shrink", json!({"trace":"trace","cmd":[]}))
    )?;
    peer.shutdown(Shutdown::Write)?;
    let mut output = BufReader::new(peer);
    assert_eq!(common::reply(&mut output)?["id"], 0);
    assert_eq!(common::reply(&mut output)?["id"], 1);
    assert!(child.wait()?.success());
    // Darwin also records FWASWRITTEN on a socket after a successful write.
    assert_eq!(
        fcntl_getfl(&socket)? & OFlags::NONBLOCK,
        initial & OFlags::NONBLOCK
    );
    Ok(())
}

#[test]
fn blocked_reply_times_out_without_queue_exhaustion() -> TestResult {
    let root = tempfile::tempdir()?;
    let mut child = server(root.path())?;
    // A single oversized reply during startup also has a finite deadline.
    block_writer(&mut child)?;
    let started = Instant::now();
    while child.try_wait()?.is_none() {
        if started.elapsed() > Duration::from_secs(8) {
            drop(child.stdout.take());
            drop(child.stdin.take());
            let _ = child.wait();
            return Err("stdout write deadline was not enforced".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(child.wait()?.code(), Some(2));
    Ok(())
}

#[test]
fn overload_never_echoes_invalid_ids_or_envelopes() -> TestResult {
    let root = tempfile::tempdir()?;
    let (mut child, _) = running_shrink(root.path(), false)?;
    fill_queue(&mut child, root.path())?;
    let input = child.stdin.as_mut().ok_or("missing stdin")?;
    let mut output = BufReader::new(child.stdout.take().ok_or("missing stdout")?);
    for invalid in [
        ping(json!({"key":"private"})),
        ping(json!(["private"])),
        ping(Value::Null),
        ping(false),
        ping(json!(1.5)),
        json!({"jsonrpc":"1.0","method":"ping","id":"private"}),
        json!({"jsonrpc":"2.0","id":"private"}),
    ] {
        writeln!(input, "{invalid}")?;
        let reply = common::reply(&mut output)?;
        assert_eq!(
            reply,
            json!({"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"Invalid Request"}})
        );
    }
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","method":"ping","id":33,"params":false})
    )?;
    let reply = common::reply(&mut output)?;
    assert_eq!(reply["id"], 33);
    assert_eq!(reply["error"]["code"], -32602);
    writeln!(input, "{}", cancel(&json!(2)))?;
    writeln!(input, "{}", cancel(&json!(1)))?;
    drop(child.stdin.take());
    for id in 3..6 {
        assert_eq!(common::reply(&mut output)?["id"], id);
    }
    assert!(child.wait()?.success());
    assert!(!root.path().join("unexpected").exists());
    Ok(())
}

#[test]
fn cancellation_reaches_child_while_overload_reply_blocks_stdout() -> TestResult {
    let root = tempfile::tempdir()?;
    let (mut child, pid) = running_shrink(root.path(), false)?;
    let input = child.stdin.as_mut().ok_or("missing stdin")?;
    for id in 2..6 {
        writeln!(
            input,
            "{}",
            json!({"jsonrpc":"2.0","method":"ping","id":id})
        )?;
    }
    // Leave stdout unread. This error frame is larger than a pipe buffer.
    let large_id = "x".repeat(512 * 1024);
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","method":"ping","id":large_id})
    )?;
    writeln!(input, "{}", cancel(&json!(1)))?;
    let stopped = wait_until(|| matches!(running(pid), Ok(false)));
    let replies = responses(child)?;
    stopped?;
    assert_eq!(replies.len(), 5);
    assert_eq!(replies[0]["id"], large_id);
    assert_eq!(replies[0]["error"]["code"], -32000);
    for (row, id) in replies[1..].iter().zip(2..6) {
        assert_eq!(row, &json!({"jsonrpc":"2.0","id":id,"result":{}}));
    }
    Ok(())
}

#[test]
fn cancellation_reaps_the_group_even_with_a_saturated_queue() -> TestResult {
    for (id, name) in [(json!("job"), "simbox_equiv"), (json!(42), "simbox_shrink")] {
        let root = tempfile::tempdir()?;
        fs::create_dir(root.path().join("world"))?;
        fs::write(root.path().join("trace"), "[1]")?;
        let ready = root.path().join("ready");
        let cmd = json!([
            "/bin/sh",
            "-c",
            r#"/bin/sleep 10 & echo "$$ $!" > "$1.tmp" && /bin/mv "$1.tmp" "$1"; wait"#,
            "sh",
            ready
        ]);
        let args = if name == "simbox_equiv" {
            json!({"from":"world","old":cmd,"new":["/usr/bin/true"]})
        } else {
            json!({"trace":"trace","cmd":cmd})
        };
        let mut child = server(root.path())?;
        let input = child.stdin.as_mut().unwrap();
        writeln!(input, "{}", call(id.clone(), name, args))?;
        wait_until(|| ready.exists())?;
        let pids = fs::read_to_string(ready)?
            .split_whitespace()
            .map(str::parse::<u32>)
            .collect::<Result<Vec<_>, _>>()?;
        assert_eq!(pids.len(), 2);
        assert_ne!(pids[0], pids[1]);
        assert!(running(pids[0])? && running(pids[1])?);

        // The first four requests fill the queue. Neither excess request
        // may block the notification or execute after capacity returns.
        for request in 10..16 {
            writeln!(
                input,
                "{}",
                json!({"jsonrpc":"2.0","id":request,"method":"ping"})
            )?;
        }
        let start = Instant::now();
        writeln!(input, "{}", cancel(&id))?;
        let mut output = BufReader::new(child.stdout.as_mut().unwrap());
        for expected in [14, 15, 10, 11, 12, 13] {
            let row = common::reply(&mut output)?;
            assert_eq!(row["id"], expected, "{row}");
            if expected >= 14 {
                assert_eq!(row["error"]["code"], -32000);
            } else {
                assert_eq!(row["result"], json!({}));
            }
        }
        assert_ping(child)?;
        assert!(start.elapsed() < Duration::from_secs(4));
        wait_until(|| {
            pids.iter()
                .copied()
                .all(|pid| running(pid).is_ok_and(|alive| !alive))
        })?;
    }
    Ok(())
}

#[test]
fn driver_cancellation_stops_an_active_probe_and_prevents_more_spawns() -> TestResult {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir()?;
    for (tool, script) in [
        (
            "adb",
            "echo $$ > ready.tmp && /bin/mv ready.tmp ready && exec /bin/sleep 10",
        ),
        ("emulator", ": > unexpected"),
    ] {
        let path = root.path().join(tool);
        fs::write(&path, format!("#!/bin/sh\n{script}\n"))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))?;
    }
    let mut child = server(root.path())?;
    let input = child.stdin.as_mut().unwrap();
    writeln!(
        input,
        "{}",
        call(1, "driver_devices", json!({"backend":"android"}))
    )?;
    let ready = root.path().join("ready");
    wait_until(|| ready.exists())?;
    let pid = fs::read_to_string(ready)?.trim().parse()?;
    assert!(running(pid)?);
    let start = Instant::now();
    writeln!(input, "{}", cancel(&json!(1)))?;
    assert_ping(child)?;
    assert!(start.elapsed() < Duration::from_secs(3));
    assert!(!running(pid)?);
    assert!(!root.path().join("unexpected").exists());
    Ok(())
}

#[test]
fn cancellation_interrupts_sqlite_during_verify_and_bisect() -> TestResult {
    let root = tempfile::tempdir()?;
    let world = root.path().join("world");
    fs::create_dir(&world)?;
    let db = rusqlite::Connection::open(world.join("snapshot.db"))?;
    db.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE evidence(i INTEGER);")?;
    drop(db);
    let spec = root.path().join("slow.simspec");
    fs::write(
        &spec,
        r#"version = 1
[[invariants]]
kind = "sqlite_query_assert"
path = "snapshot.db"
query = "WITH RECURSIVE n(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM n WHERE x<1000000000) SELECT max(x) FROM n"
expected = 1000000000
"#,
    )?;
    let digest = simbox_verify::file_sha256(&spec)?;
    let pin = simbox_verify::world_sha256(&world)?;
    fs::write(
        root.path().join("history"),
        json!({
            "checkpoint":"world","checkpoint_sha256":pin,"spec_sha256":digest,
            "revisions":[{"revision":"first","artifact_sha256":pin,"world":"world"},
                         {"revision":"last","artifact_sha256":pin,"world":"world"}]
        })
        .to_string(),
    )?;
    for (name, args) in [
        (
            "simbox_verify",
            json!({"spec":"slow.simspec","spec_sha256":digest,"world":"world"}),
        ),
        (
            "simbox_bisect",
            json!({"spec":"slow.simspec","spec_sha256":digest,"history":"history"}),
        ),
    ] {
        let mut child = server(root.path())?;
        let input = child.stdin.as_mut().unwrap();
        writeln!(input, "{}", call(1, name, args))?;
        // SQLite creates this file only after opening the private WAL copy.
        let scratch = root.path().join("state/verify");
        wait_until(|| {
            fs::read_dir(&scratch).is_ok_and(|mut dirs| {
                dirs.any(|d| d.is_ok_and(|d| d.path().join("main.db-shm").exists()))
            })
        })?;
        let start = Instant::now();
        writeln!(input, "{}", cancel(&json!(1)))?;
        assert_ping(child)?;
        assert!(start.elapsed() < Duration::from_secs(4));
        assert_eq!(fs::read_dir(&scratch)?.count(), 0);
    }
    Ok(())
}

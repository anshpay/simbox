mod common;
use serde_json::Value;
use std::{
    io::{BufReader, Write},
    process::{Command, Stdio},
};

#[cfg(feature = "standalone")]
const BIN: &str = env!("CARGO_BIN_EXE_simbox-v2");
#[cfg(not(feature = "standalone"))]
const BIN: &str = env!("CARGO_BIN_EXE_simbox");

#[test]
fn expense_migration_and_stdio() -> std::io::Result<()> {
    let status = Command::new("bash")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/release-e2e.sh"))
        .arg(BIN)
        .status()?;
    assert!(status.success());
    Ok(())
}

#[test]
fn json_errors_and_bounded_rpc_resynchronization() -> Result<(), Box<dyn std::error::Error>> {
    let failure = Command::new(BIN).args(["--json", "diff"]).output()?;
    assert_eq!(failure.status.code(), Some(2));
    assert_eq!(
        serde_json::from_slice::<Value>(&failure.stdout)?["ok"],
        false
    );
    let mut child = Command::new(BIN)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().ok_or("missing stdin")?;
    input.write_all(&vec![b'0'; 1024 * 1024 + 30])?;
    writeln!(input, "\ninvalid")?;
    for line in [
        r#"{"jsonrpc":"2.0","id":1,"method":"bad"}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"simbox_diff","arguments":{}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","method":"ping"}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#,
    ] {
        writeln!(input, "{line}")?;
    }
    drop(input);
    let output = child.wait_with_output()?;
    assert!(output.status.success());
    let responses = std::str::from_utf8(&output.stdout)?
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(responses.len(), 6);
    for (r, code) in responses
        .iter()
        .zip([-32600, -32700, -32601, -32600, -32600])
    {
        assert_eq!(r["error"]["code"], code);
    }
    assert_eq!(responses[5]["id"], 3);
    Ok(())
}

#[test]
fn wal_reads_committed_data_without_writing_the_snapshot() -> Result<(), Box<dyn std::error::Error>>
{
    use rusqlite::Connection;
    use simbox_verify::world_sha256;
    let root = tempfile::tempdir()?;
    let a = root.path().join("a");
    let b = root.path().join("b");
    std::fs::create_dir(&a)?;
    std::fs::create_dir(&b)?;
    let c = Connection::open(a.join("db.sqlite"))?;
    c.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY); PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO t VALUES (43);")?;
    std::fs::copy(a.join("db.sqlite"), b.join("db.sqlite"))?;
    let initial = world_sha256(&a)?;
    let candidate = world_sha256(&b)?;
    let r = Command::new(BIN)
        .env("SIMBOX_HOME", root.path().join("scratch"))
        .arg("diff")
        .arg(&a)
        .arg(&b)
        .arg("--json")
        .output()?;
    assert_eq!(
        r.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&r.stdout)
    );
    let value = serde_json::from_slice::<Value>(&r.stdout)?;
    assert_eq!(value["first_difference"]["key"]["id"], 43);
    assert_eq!(initial, world_sha256(&a)?);
    assert_eq!(candidate, world_sha256(&b)?);
    Ok(())
}

#[test]
fn no_implicit_shell_and_no_false_equivalence_on_crash() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let world = root.path().join("world");
    std::fs::create_dir(&world)?;
    let run = |old: &str, new: &str| {
        Command::new(BIN)
            .env("SIMBOX_HOME", root.path().join("scratch"))
            .arg("equiv")
            .arg("--from")
            .arg(&world)
            .args(["--old", old, "--new", new, "--json"])
            .output()
    };
    let status = run("/usr/bin/true", "/usr/bin/false")?;
    assert_eq!(status.status.code(), Some(1));
    assert_eq!(
        serde_json::from_slice::<Value>(&status.stdout)?["first_difference"]["kind"],
        "command_exit"
    );
    assert_eq!(
        run("/usr/bin/false", "/usr/bin/false")?.status.code(),
        Some(2)
    );
    assert_eq!(
        run("/usr/bin/true; touch injected", "/usr/bin/true")?
            .status
            .code(),
        Some(2)
    );
    Ok(())
}

#[test]
fn mcp_checks_session_ids_stale_clocks_and_locality_before_effects()
-> Result<(), Box<dyn std::error::Error>> {
    use serde_json::json;
    let root = tempfile::tempdir()?;
    let mut child = Command::new(BIN)
        .arg("mcp")
        .env("SIMBOX_HOME", root.path().join("unused"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().ok_or("missing stdin")?;
    let arm = |id: Value, upstream: &str| json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"fault_arm","arguments":{"upstream":upstream}}});
    let advance = |id: i32, ms: i64| json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":"clock_advance","arguments":{"expected_ms":ms,"millis":10}}});
    let mut output = BufReader::new(child.stdout.take().ok_or("missing stdout")?);
    let mut responses = Vec::new();
    for message in [
        arm(json!(1), "127.0.0.1:1234"),
        json!({"jsonrpc":"2.0","method":"initialize","id":2,"params":{"protocolVersion":"2025-11-25"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        arm(Value::Null, "127.0.0.1:1234"),
        arm(json!(1.5), "127.0.0.1:1234"),
        arm(json!(4), "192.0.2.10:1234"),
        arm(json!(5), "127.0.0.1:1234"),
        advance(6, 0),
        advance(7, 0),
        advance(8, 10),
        arm(json!(9), "127.0.0.1:1234"),
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"fault_replay"}}),
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"fault_arm","arguments":{"upstream":"127.0.0.1:1234","count":0}}}),
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"fault_stop"}}),
        json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"fault_events"}}),
        json!({"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"fault_events","arguments":{"cursor":-1}}}),
    ] {
        writeln!(input, "{message}")?;
        if message.get("id").is_some() {
            responses.push(common::reply(&mut output)?);
        }
    }
    drop(input);
    assert!(child.wait()?.success());
    assert!(std::io::BufRead::fill_buf(&mut output)?.is_empty());
    assert_eq!(responses.len(), 15);
    for i in [0, 2, 3] {
        assert_eq!(responses[i]["error"]["code"], -32600);
    }
    for i in [4, 11, 14] {
        assert_eq!(responses[i]["error"]["code"], -32602);
    }
    for (i, reason) in [
        (7, "stale clock value"),
        (9, "stop the active proxy first"),
        (10, "no recorded exchanges"),
        (13, "arm a proxy first"),
    ] {
        assert!(responses[i].get("error").is_none(), "{}", responses[i]);
        let result = &responses[i]["result"];
        assert_eq!(result["isError"], true);
        assert_eq!(result["structuredContent"]["error"], reason);
    }
    assert_eq!(
        responses[12]["result"]["structuredContent"]["stopped"],
        true
    );
    assert_eq!(responses[5]["result"]["structuredContent"]["epoch_ms"], 0);
    assert_eq!(responses[6]["result"]["structuredContent"]["epoch_ms"], 10);
    assert_eq!(responses[8]["result"]["structuredContent"]["epoch_ms"], 20);
    assert!(!root.path().join("unused").exists());
    Ok(())
}

#[test]
fn chaos_fails_when_the_requested_drop_never_fires() -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new(BIN)
        .args([
            "chaos",
            "--upstream",
            "127.0.0.1:1234",
            "--cmd",
            "true",
            "--json",
        ])
        .output()?;
    assert_eq!(out.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&out.stdout)?;
    assert_eq!(result["exit_code"], 0);
    assert_eq!(result["drops"], 0);
    assert_eq!(result["passed"], false);
    Ok(())
}

#[test]
fn chaos_options_stay_literal_in_other_command_groups() -> Result<(), Box<dyn std::error::Error>> {
    let root = tempfile::tempdir()?;
    let world = root.path().join("world");
    std::fs::create_dir(&world)?;
    let out = Command::new(BIN)
        .env("SIMBOX_HOME", root.path().join("state"))
        .args(["equiv", "--from"])
        .arg(world)
        .args([
            "--old", "true", "--new", "python3", "-I", "-c",
            "import sys; assert sys.argv[1:] == ['--count', '2', '--epoch-ms=42', '--method', 'PUT']",
            "--count", "2", "--epoch-ms=42", "--method", "PUT", "--json",
        ])
        .output()?;
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout)?["equivalent"],
        true
    );
    Ok(())
}

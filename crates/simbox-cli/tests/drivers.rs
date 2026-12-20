#![cfg(test)]

use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Command, Stdio},
};

const BIN: &str = env!("CARGO_BIN_EXE_simbox");

fn isolated(root: &Path) -> Command {
    let mut cmd = Command::new(BIN);
    cmd.env_clear()
        .current_dir(root)
        .env("HOME", root)
        .env("PATH", root)
        .env("SIMBOX_HOME", root.join("home"))
        .env("SIMBOX_FORCE_COPY", "1")
        .env("X86SIM_DATA_DIR", root.join("sim"));
    cmd
}

fn cli(root: &Path, args: &[&str], status: i32) -> Value {
    let out = isolated(root).args(args).arg("--json").output().unwrap();
    assert_eq!(out.status.code(), Some(status), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}

fn rpc(root: &Path, calls: &[(&str, Value)]) -> Vec<Value> {
    let mut child = isolated(root)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    for msg in [
        json!({"jsonrpc":"2.0","id":0,"method":"initialize"}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    ] {
        writeln!(input, "{msg}").unwrap();
    }
    for (i, (name, args)) in calls.iter().enumerate() {
        let msg = json!({"jsonrpc":"2.0","id":i+2,"method":"tools/call","params":{"name":name,"arguments":args}});
        writeln!(input, "{msg}").unwrap();
    }
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","id":calls.len()+2,"method":"ping"})
    )
    .unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
    let rows: Vec<Value> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    assert_eq!(rows.len(), calls.len() + 3);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row["id"], i);
        assert_eq!(row["jsonrpc"], "2.0");
        assert!(row["error"].is_null(), "{row}");
    }
    rows[2..2 + calls.len()]
        .iter()
        .map(|row| {
            let result = &row["result"];
            assert_eq!(
                result["content"][0]["text"],
                result["structuredContent"].to_string()
            );
            result.clone()
        })
        .collect()
}

fn script(root: &Path, name: &str, body: &str) {
    let file = root.join(name);
    fs::write(&file, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(file, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn no_sdk_errors_match_across_transports_and_stdio_recovers() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let discovery = cli(root, &["driver", "probe"], 0);
    let reports = discovery["drivers"].as_array().unwrap();
    assert_eq!(reports.len(), 3);
    assert!(reports.iter().all(|r| r["node"]["ready"] == false));
    assert_eq!(
        reports
            .iter()
            .filter(|r| r["licensing_notice"].is_object())
            .count(),
        2
    );
    let missing = cli(root, &["driver", "devices", "android"], 2);
    assert_eq!(missing["code"], "missing_tool");
    assert_eq!(missing["type"], "driver");
    assert_eq!(missing["ok"], false);
    assert_eq!(missing["ownership_unconfirmed"], false);
    assert!(missing["hint"].is_string() && missing["error"].is_string());
    let denied = cli(
        root,
        &[
            "driver",
            "route",
            "verify",
            "--policy",
            r#"{"deny":["verify"]}"#,
        ],
        2,
    );
    assert_eq!(denied["code"], "policy_denied");
    let unavailable = cli(
        root,
        &["driver", "route", "sign", "--backend", "linux-x86sim"],
        2,
    );
    assert_eq!(unavailable["code"], "missing_capability");
    let id =
        json!({"kind":"android","avd_name":"Pixel","serial":"emulator-5554","transport_id":"19"});
    let rows = rpc(
        root,
        &[
            ("driver_devices", json!({"backend":"android"})),
            (
                "driver_route",
                json!({"step":"verify","policy":{"deny":["verify"]}}),
            ),
            (
                "driver_route",
                json!({"step":"sign","backend":"linux-x86sim"}),
            ),
            (
                "driver_capture",
                json!({"identity":id,"bundle_id":"com.example.app"}),
            ),
            (
                "driver_restore",
                json!({"identity":id,"bundle_id":"com.example.app","snapshot_digest":"a".repeat(64)}),
            ),
            ("driver_teardown", json!({"identity":id})),
            ("driver_reconcile", json!({"identity":id})),
            ("simbox_discover", json!({})),
        ],
    );
    for (row, expected) in rows.iter().zip([
        &missing,
        &denied,
        &unavailable,
        &missing,
        &missing,
        &missing,
        &missing,
    ]) {
        assert_eq!(row["isError"], true);
        assert_eq!(&row["structuredContent"], expected);
    }
    assert_eq!(rows[7]["isError"], false);
    assert_eq!(
        rows[7]["structuredContent"]["drivers"],
        discovery["drivers"]
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        cli(root, &["driver", "devices", "mac-native"], 2)["code"],
        "unsupported_host"
    );
    assert!(!root.join("home").exists());
}

#[test]
fn tier_zero_and_mcp_handshake_never_invoke_mobile_tools() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    for name in ["x86sim", "adb", "emulator", "xcrun", "sysctl", "xcodebuild"] {
        script(root, name, "echo called >> \"$HOME/probes\"; exit 1");
    }
    cli(root, &["init-spec"], 0);
    let world = "example.simspec.world";
    let snap = cli(root, &["snap", world], 0);
    let fork = cli(
        root,
        &[
            "fork",
            snap["digest"].as_str().unwrap(),
            "--label",
            "control",
        ],
        0,
    );
    for v in [&snap, &fork] {
        assert_eq!(v["copy_strategy"], "copy");
        assert_eq!(v["copy_stats"]["reflink_files"], 0);
    }
    cli(root, &["diff", world, fork["path"].as_str().unwrap()], 0);
    let receipt = cli(
        root,
        &["verify", "--world", world, "--spec", "example.simspec"],
        0,
    );
    assert_eq!(receipt["evidence_tier"], "snapshot");
    assert_eq!(
        receipt["kernel_receipt"]["evidence_tier"],
        "deterministic_sim"
    );
    assert_eq!(receipt["kernel_pin"].as_str().unwrap().len(), 64);
    cli(
        root,
        &[
            "equiv",
            "--from",
            world,
            "--old",
            "/usr/bin/true",
            "--new",
            "/usr/bin/true",
        ],
        0,
    );
    cli(
        root,
        &[
            "chaos",
            "--upstream",
            "127.0.0.1:1234",
            "--cmd",
            "/usr/bin/true",
        ],
        1,
    );
    cli(
        root,
        &["bisect", "--history", "absent", "--spec", "example.simspec"],
        2,
    );
    cli(
        root,
        &["shrink", "--trace", "absent", "--cmd", "/usr/bin/true"],
        2,
    );
    rpc(
        root,
        &[("simbox_diff", json!({"world_a":world,"world_b":world}))],
    );
    assert!(!root.join("probes").exists());
    cli(root, &["driver", "probe"], 0);
    assert!(root.join("probes").exists());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn emulated_build_requires_policy_and_stopped_device_is_fenced() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("sim/devices/Phone")).unwrap();
    script(
        root,
        "x86sim",
        r#"case "$1" in
check) echo '{"schema":1,"ready":true,"checks":[]}' ;;
runtime) echo '{"schema":1,"runtimes":[{"name":"iOS","downloaded":true}]}' ;;
device) echo '{"schema":1,"phones":[{"name":"Phone","uuid":"11111111-2222-4333-8444-555555555555","state":"stopped"}]}' ;;
*) exit 1 ;;
esac"#,
    );
    let args = ["driver", "route", "build", "--backend", "linux-x86sim"];
    let report = cli(root, &args, 0);
    assert_eq!(report["driver"]["node"]["provenance"], "linux-emulated");
    let policy = json!({"require_apple_hardware_for":["build"]});
    let refused = cli(
        root,
        &[args.as_slice(), &["--policy", &policy.to_string()]].concat(),
        2,
    );
    assert_eq!(refused["code"], "provenance_refused");
    let inventory = cli(root, &["driver", "devices", "linux-x86sim"], 0);
    let id = &inventory["devices"][0]["identity"];
    assert_eq!(id["kind"], "x86_sim");
    let fenced = cli(
        root,
        &["driver", "teardown", "--identity", &id.to_string()],
        1,
    );
    assert_eq!(fenced["code"], "lease_fenced");
    let replies = rpc(
        root,
        &[
            (
                "driver_route",
                json!({"step":"build","backend":"linux-x86sim","policy":policy}),
            ),
            ("driver_teardown", json!({"identity":id})),
        ],
    );
    for (i, expected) in [refused, fenced].iter().enumerate() {
        assert_eq!(replies[i]["isError"], true);
        assert_eq!(&replies[i]["structuredContent"], expected);
    }
}

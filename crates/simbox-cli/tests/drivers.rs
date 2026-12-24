#![cfg(test)]

mod common;
use serde_json::{Value, json};
use std::{
    fs,
    io::{BufReader, Write},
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
    cli_command(isolated(root), args, status)
}

fn cli_command(mut command: Command, args: &[&str], status: i32) -> Value {
    let out = command.args(args).arg("--json").output().unwrap();
    assert_eq!(out.status.code(), Some(status), "{out:?}");
    assert!(out.stderr.is_empty(), "{out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}

fn rpc(root: &Path, calls: &[(&str, Value)]) -> Vec<Value> {
    rpc_command(isolated(root), calls)
}

fn rpc_command(mut command: Command, calls: &[(&str, Value)]) -> Vec<Value> {
    let mut child = command
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut rows = Vec::new();
    for msg in [
        json!({"jsonrpc":"2.0","id":0,"method":"initialize"}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    ] {
        writeln!(input, "{msg}").unwrap();
        if msg.get("id").is_some() {
            rows.push(common::reply(&mut output).unwrap());
        }
    }
    for (i, (name, args)) in calls.iter().enumerate() {
        let msg = json!({"jsonrpc":"2.0","id":i+2,"method":"tools/call","params":{"name":name,"arguments":args}});
        writeln!(input, "{msg}").unwrap();
        rows.push(common::reply(&mut output).unwrap());
    }
    writeln!(
        input,
        "{}",
        json!({"jsonrpc":"2.0","id":calls.len()+2,"method":"ping"})
    )
    .unwrap();
    drop(input);
    rows.push(common::reply(&mut output).unwrap());
    assert!(std::io::BufRead::fill_buf(&mut output).unwrap().is_empty());
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success() && output.stderr.is_empty(),
        "{output:?}"
    );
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

/// Write a program in another process. A test that forks while this one is writing would hold
/// the file open, and Linux refuses to run a file that is open for writing.
fn script(root: &Path, name: &str, body: &str) {
    let written = Command::new("/bin/sh")
        .args([
            "-c",
            r#"printf '#!/bin/sh\n%s\n' "$2" > "$1" && chmod 700 "$1""#,
            "sh",
        ])
        .arg(root.join(name))
        .arg(body)
        .status();
    assert!(written.unwrap().success());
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
    let code = if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "missing_tool"
    } else {
        "unsupported_host"
    };
    assert_eq!(unavailable["code"], code);
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let tools = cli(root, &["driver", "devices", "linux-x86sim"], 2);
        let hint = unavailable["hint"].as_str().unwrap();
        assert!(hint.contains(tools["hint"].as_str().unwrap()));
        assert!(hint.contains("Installing tools alone cannot satisfy"));
    }
    assert!(
        unavailable["hint"]
            .as_str()
            .unwrap()
            .contains("Apple hardware")
    );
    #[cfg(target_os = "linux")]
    assert_eq!(
        cli(
            root,
            &["driver", "route", "sign", "--backend", "mac-native"],
            2
        )["code"],
        "unsupported_host"
    );
    let human = isolated(root).args(["driver", "probe"]).output().unwrap();
    let banner = String::from_utf8_lossy(&human.stderr);
    assert!(human.status.success() && banner.contains("0/3") && !banner.contains("PASS"));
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
fn adb_on_another_computer_is_never_asked() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    // `adb devices -l` runs the file `devices` below.
    std::os::unix::fs::symlink("/bin/sh", root.join("adb")).unwrap();
    fs::write(root.join("devices"), "echo List of devices attached").unwrap();
    let (asked, refused) = ("missing_tool", "capability_unsupported");
    for (name, value, code) in [
        ("ADB_SERVER_SOCKET", "tcp:localhost:5038", asked),
        ("ADB_SERVER_SOCKET", "tcp:192.0.2.7:5037", refused),
        ("ANDROID_ADB_SERVER_ADDRESS", "192.0.2.7", refused),
    ] {
        let mut command = isolated(root);
        command.env(name, value);
        let error = cli_command(command, &["driver", "devices", "android"], 2);
        assert_eq!(error["code"], code, "{error}");
    }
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
const PHONE_UUID: &str = "11111111-2222-4333-8444-555555555555";

/// A phone as x86Sim lays it out: its row has a folder, its UUID is in `sim.env`.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn x86sim_phone(root: &Path, name: &str, uuids: &[&str], state: &str) -> Value {
    let id = format!("device-a64-{}", name.to_lowercase());
    let dir = root.join("sim/var").join(&id);
    fs::create_dir_all(&dir).unwrap();
    let env: String = uuids
        .iter()
        .map(|uuid| format!("SIMULATOR_UDID={uuid}\n"))
        .collect();
    fs::write(dir.join("sim.env"), env).unwrap();
    json!({"id":id,"name":name,"model":"iPhone 17 Pro","os":"iOS 27.2","state":state,"path":dir})
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn x86sim_fixture(root: &Path) {
    script(
        root,
        "x86sim",
        r#"case "$1" in
check) echo '{"schema":1,"ready":true,"checks":[]}' ;;
runtime) echo '{"schema":1,"runtimes":[{"name":"iOS","downloaded":true}]}' ;;
device) read -r inventory < "$HOME/inventory"; echo "$inventory" ;;
*) exit 1 ;;
esac"#,
    );
    fs::write(
        root.join("inventory"),
        json!({"schema":1, "phones":[x86sim_phone(root, "Phone", &[PHONE_UUID], "off")]})
            .to_string(),
    )
    .unwrap();
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn emulated_build_requires_policy_and_stopped_device_is_fenced() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    x86sim_fixture(root);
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

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn restore_fence_survives_xdg_changes_across_cli_and_mcp() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    x86sim_fixture(root);
    let command = |xdg: Option<&str>| {
        let mut cmd = isolated(root);
        cmd.env_remove("SIMBOX_HOME");
        if let Some(dir) = xdg {
            cmd.env("XDG_DATA_HOME", root.join(dir));
        }
        cmd
    };
    let run = |xdg, args: &[&str], status| cli_command(command(xdg), args, status);
    let first = Some("xdg-a");
    let listing = run(first, &["driver", "devices", "linux-x86sim"], 0);
    let id = &listing["devices"][0]["identity"];
    let identity = id.to_string();
    let digest = "a".repeat(64);
    let restore = [
        "driver",
        "restore",
        "--identity",
        &identity,
        "--bundle-id",
        "com.example.app",
        "--snapshot-digest",
        &digest,
    ];
    let reconcile = ["driver", "reconcile", "--identity", &identity];

    // A missing snapshot gives us a real Acquire + Release. Replay only the
    // Acquire prefix to simulate the writer exiting during restore.
    let missing = run(first, &restore, 2);
    let home = root.join(".local/share/simbox");
    let journal = fs::read_dir(home.join("driver-leases"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let entries = fs::read_to_string(&journal).unwrap();
    assert_eq!(entries.lines().count(), 2);
    fs::write(&journal, entries.split_inclusive('\n').next().unwrap()).unwrap();
    let freeze = home.join("x86sim/freeze");
    let intent = freeze.join("11111111-2222-4333-8444-555555555555.restoring");
    fs::write(&intent, b"interrupted").unwrap();

    for xdg in [Some("xdg-b"), None, first] {
        assert_eq!(run(xdg, &reconcile, 1)["requires_reconciliation"], true);
        let blocked = run(xdg, &restore, 1);
        assert_eq!(blocked["code"], "unconfirmed_effect");
        assert_eq!(blocked["ownership_unconfirmed"], true);
        assert_eq!(blocked["requires_reconciliation"], true);
        let replies = rpc_command(
            command(xdg),
            &[(
                "driver_restore",
                json!({
                    "identity":id, "bundle_id":"com.example.app", "snapshot_digest":digest
                }),
            )],
        );
        assert_eq!(replies[0]["isError"], true);
        assert_eq!(replies[0]["structuredContent"], blocked);
        assert!(intent.is_file());
    }
    fs::remove_file(intent).unwrap();
    fs::File::open(freeze).unwrap().sync_all().unwrap();
    run(None, &reconcile, 0);
    assert_eq!(run(Some("xdg-b"), &restore, 2), missing);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn duplicate_inventory_claims_are_identity_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    x86sim_fixture(root);
    let listing = cli(root, &["driver", "devices", "linux-x86sim"], 0);
    let id = &listing["devices"][0]["identity"];
    let phones = ["Phone", "Copy"].map(|name| x86sim_phone(root, name, &[PHONE_UUID], "off"));
    fs::write(
        root.join("inventory"),
        json!({"schema":1,"phones":phones}).to_string(),
    )
    .unwrap();
    let error = cli(
        root,
        &["driver", "teardown", "--identity", &id.to_string()],
        2,
    );
    assert_eq!(error["code"], "identity_ambiguous");
    assert_eq!(error["ownership_unconfirmed"], false);
    assert_eq!(error["requires_reconciliation"], false);
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn filtered_conflicting_uuid_claims_stay_identity_ambiguous_in_cli_and_mcp() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    x86sim_fixture(root);
    let listing = cli(root, &["driver", "devices", "linux-x86sim"], 0);
    let identity = listing["devices"][0]["identity"].to_string();
    let sibling = ["aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", PHONE_UUID];
    fs::write(
        root.join("inventory"),
        json!({"schema":1, "phones":[
            x86sim_phone(root, "Phone", &[PHONE_UUID], "off"),
            x86sim_phone(root, "Sibling", &sibling, "off")
        ]})
        .to_string(),
    )
    .unwrap();

    let cli_error = cli(root, &["driver", "teardown", "--identity", &identity], 2);
    assert_eq!(cli_error["code"], "identity_ambiguous");
    assert_eq!(cli_error["ownership_unconfirmed"], false);

    let replies = rpc(
        root,
        &[(
            "driver_teardown",
            json!({"identity":serde_json::from_str::<Value>(&identity).unwrap()}),
        )],
    );
    assert_eq!(replies[0]["isError"], true);
    assert_eq!(
        replies[0]["structuredContent"]["code"],
        "identity_ambiguous"
    );
    assert_eq!(
        replies[0]["structuredContent"]["ownership_unconfirmed"],
        false
    );
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn reconcile_clears_interrupted_x86sim_stop_after_recorded_generations_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    x86sim_fixture(root);
    let listing = cli(root, &["driver", "devices", "linux-x86sim"], 0);
    let identity = listing["devices"][0]["identity"].clone();
    let identity_text = identity.to_string();

    // Leave a real lease journal in the active state, then publish the same
    // durable stop record a crashed teardown would have left behind.
    cli(
        root,
        &[
            "driver",
            "restore",
            "--identity",
            &identity_text,
            "--bundle-id",
            "com.example.app",
            "--snapshot-digest",
            &"a".repeat(64),
        ],
        2,
    );
    let lease_journal = fs::read_dir(root.join("home/driver-leases"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let entries = fs::read_to_string(&lease_journal).unwrap();
    fs::write(
        &lease_journal,
        entries.split_inclusive('\n').next().unwrap(),
    )
    .unwrap();
    let freeze = root.join("home/x86sim/freeze");
    fs::create_dir_all(&freeze).unwrap();
    let uuid = identity["uuid"].as_str().unwrap();
    fs::write(
        freeze.join(format!("{uuid}.stopping")),
        json!({
            "schema":1,
            "uuid":uuid,
            "device_name":"Phone",
            "device_dir":identity["device_dir"],
            "pids":[{"pid":999999,"starttime_ticks":1}]
        })
        .to_string(),
    )
    .unwrap();

    let reconciled = cli(
        root,
        &["driver", "reconcile", "--identity", &identity_text],
        0,
    );
    assert_eq!(reconciled["reconcile"]["kind"], "x86_sim");
    assert!(!freeze.join(format!("{uuid}.stopping")).exists());
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[test]
fn exhausted_journal_after_release_exits_two_without_reconciliation() {
    use simbox_verify::session::drivers::Sha256Digest;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    x86sim_fixture(root);
    // Other tests look through the same processes, so this phone needs an ID of its own.
    let uuid = "99999999-2222-4333-8444-555555555555";
    let inventory = |state| {
        let phones = [x86sim_phone(root, "Phone", &[uuid], state)];
        fs::write(
            root.join("inventory"),
            json!({"schema":1, "phones":phones}).to_string(),
        )
        .unwrap();
    };
    inventory("off");
    let listing = cli(root, &["driver", "devices", "linux-x86sim"], 0);
    let id = &listing["devices"][0]["identity"];
    let identity = id.to_string();
    cli(
        root,
        &[
            "driver",
            "restore",
            "--identity",
            &identity,
            "--bundle-id",
            "com.example.app",
            "--snapshot-digest",
            &"a".repeat(64),
        ],
        2,
    );
    let journal = fs::read_dir(root.join("home/driver-leases"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let entries = fs::read_to_string(&journal).unwrap();
    // Pad the first record with valid JSON whitespace. Leave enough space
    // in the 4 MiB file for Acquire and Release but not BeginCool.
    let (first, rest) = entries.split_once('\n').unwrap();
    let padding = 4 * 1024 * 1024 - entries.len() - 512;
    let padded = format!("{}{}", &first[64..], " ".repeat(padding));
    let checksum = Sha256Digest::of(padded.as_bytes());
    fs::write(&journal, format!("{checksum}{padded}\n{rest}")).unwrap();
    inventory("running");
    // Only a phone with a verified process gets as far as the lease. That process has to run
    // the same file as `x86sim`, so use a shell, which reads the command's name as a script.
    let x86sim = root.join("x86sim");
    for command in ["check", "runtime", "device"] {
        let body = fs::read_to_string(&x86sim).unwrap();
        fs::write(root.join(command), format!("set -- {command}\n{body}")).unwrap();
    }
    fs::remove_file(&x86sim).unwrap();
    // Copied in another process for the reason `script` gives.
    let copied = Command::new("cp").arg("/bin/sh").arg(&x86sim).status();
    assert!(copied.unwrap().success());
    let mut phone = Command::new(&x86sim)
        .args(["-c", "read -r _"])
        .env_clear()
        .env("SIMULATOR_UDID", uuid)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    let error = cli(root, &["driver", "teardown", "--identity", &identity], 2);
    drop(phone.stdin.take());
    phone.wait().unwrap();
    assert_eq!(error["code"], "lease_fenced");
    assert!(error["error"].as_str().unwrap().contains("exhausted"));
    assert_eq!(error["ownership_unconfirmed"], false);
    assert_eq!(error["requires_reconciliation"], false);
    let log = fs::read_to_string(journal).unwrap();
    assert_eq!(log.lines().count(), 4);
    assert!(
        log.lines()
            .last()
            .unwrap()
            .contains("\"event\":\"release\"")
    );
}

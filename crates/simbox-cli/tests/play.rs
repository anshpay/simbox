#![cfg(test)]

use serde_json::{Value, json};
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

/// Plays a one-reading recording that uses `unit` for acceleration.
fn play(root: &Path, platform: &str, unit: &str, options: &[&str]) -> Output {
    command(root, platform, unit, options).output().unwrap()
}

fn command(root: &Path, platform: &str, unit: &str, options: &[&str]) -> Command {
    let file = root.join("recording.jsonl");
    let rows = [
        json!({"type":"start","format":1,"platform":platform,"source":"phone",
            "build":"0".repeat(64),"recording":"0".repeat(32),"model":"Phone"}),
        json!({"type":"motion","step":"tilt","accelerometer":unit,"gyroscope":null}),
        json!({"type":"sample","sensor":"accelerometer","t":0,"v":[0,0,-1]}),
        json!({"type":"motion_end","samples":1}),
        json!({"type":"end","records":5}),
    ];
    fs::write(&file, rows.map(|row| format!("{row}\n")).concat()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_simbox"));
    command
        // Never reach the emulators and simulators of the person running the tests.
        .env_clear()
        .env("HOME", root)
        .env("SIMBOX_HOME", root.join("home"))
        .arg("play")
        .arg(&file)
        .arg("tilt")
        .args(options);
    command
}

#[test]
fn an_iphone_recording_never_goes_to_an_android_emulator() {
    let root = tempfile::tempdir().unwrap();
    let out = play(root.path(), "ios", "g", &["--json"]);
    let error: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(2), "{error}");
    assert!(error.to_string().contains("x86sim"), "{error}");
}

#[test]
fn text_from_a_recording_cannot_control_the_terminal() {
    let root = tempfile::tempdir().unwrap();
    let out = play(root.path(), "android", "\u{1b}[2J\"x\"", &[]);
    let shown = String::from_utf8(out.stderr).unwrap();
    // Quotes stay, so commands in an error can be pasted.
    assert!(shown.contains(r#"not \u{1b}[2J"x""#), "{shown:?}");
}

/// This stops at the first tool the command runs, so it needs no emulator.
/// What a stop does during playback is tested in simbox-verify.
#[test]
fn ctrl_c_ends_the_command_itself_rather_than_killing_it() {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    // `adb version` runs the file `version` below, which presses Ctrl-C on the
    // command that started it and then keeps working. Nothing written here is
    // executed, which could fail while another test starts a program.
    for tool in ["platform-tools/adb", "emulator/emulator"] {
        let tool = root.join(tool);
        fs::create_dir(tool.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink("/bin/sh", tool).unwrap();
    }
    fs::write(
        root.join("version"),
        "kill -INT $PPID; sleep 2; : > finished",
    )
    .unwrap();
    let out = command(root, "android", "m/s2", &[])
        .current_dir(root)
        .env("ANDROID_HOME", root)
        .output()
        .unwrap();
    // A command killed by the signal has no exit code.
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let shown = String::from_utf8(out.stderr).unwrap();
    assert_eq!(shown, "error: CommandFailed: stopped before it began\n");
    assert!(!root.join("finished").exists(), "it waited for the tool");
}

#![cfg(test)]

use serde_json::Value;
use std::{fs, os::unix::fs::MetadataExt, path::Path, process::Command};
const BIN: &str = env!("CARGO_BIN_EXE_simbox");

fn cli(root: &Path, args: &[&str], code: i32) -> Value {
    let out = Command::new(BIN)
        .current_dir(root)
        .env_clear()
        .env("SIMBOX_HOME", root.join("state"))
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn sealed_inputs_are_checked_and_only_copies_are_writable() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let run = |args: &[&str]| cli(root, args, 0);
    run(&["init-spec"]);
    let world = "example.simspec.world";
    fs::write(root.join(world).join("marker"), "original").unwrap();
    let snap = run(&["snap", world]);
    let id = snap["digest"].as_str().unwrap();
    let sealed = format!("state/worlds/snapshots/{id}.simworld");
    let data = format!("{sealed}/data");
    for input in [id, &format!("{id}.simworld"), &sealed, &data] {
        assert_eq!(
            run(&[
                "verify",
                "--world",
                input,
                "--before",
                id,
                "--spec",
                "example.simspec"
            ])["passed"],
            true
        );
        assert_eq!(run(&["diff", input, id])["equivalent"], true);
    }
    let local = format!("{id}.simworld");
    std::os::unix::fs::symlink("missing", root.join(&local)).unwrap();
    for input in [
        &local,
        &format!("{local}/"),
        &format!("{local}/."),
        &format!("{local}/data"),
    ] {
        let error = cli(root, &["diff", input, id], 2);
        assert!(
            error["error"]
                .as_str()
                .unwrap()
                .contains("local snapshot reference")
        );
    }
    cli(root, &["fork", &local, "--label", "broken"], 2);
    assert!(!root.join("state/worlds/forks/broken").exists());
    fs::remove_file(root.join(&local)).unwrap();
    assert_eq!(run(&["diff", &local, id])["equivalent"], true);
    let fork = run(&["fork", &sealed, "--label", "writable"]);
    let marker = Path::new(fork["path"].as_str().unwrap()).join("marker");
    assert_ne!(fs::metadata(marker).unwrap().mode() & 0o200, 0);
    let write = "echo changed > marker";
    assert_eq!(
        run(&[
            "equiv", "--from", &data, "--old", "/bin/sh", "-c", write, "--new", "/bin/sh", "-c",
            write
        ])["equivalent"],
        true
    );
    let original = root.join(data).join("marker");
    assert_eq!(fs::read_to_string(&original).unwrap(), "original");
    assert_eq!(fs::metadata(&original).unwrap().mode() & 0o200, 0);
    let error = cli(root, &["diff", &"0".repeat(64), id], 2);
    assert!(error["error"].as_str().unwrap().contains("snapshot digest"));
}

#[test]
fn file_limit_returns_json_and_recovery_only_removes_claimed_stages() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir(root.join("input")).unwrap();
    fs::write(root.join("input/large"), vec![0; 65536]).unwrap();
    let out = Command::new("/bin/sh")
        .args([
            "-c",
            r#"ulimit -f 4 && exec "$1" snap input --json"#,
            "test",
            BIN,
        ])
        .current_dir(root)
        .env("SIMBOX_FORCE_COPY", "1")
        .env("SIMBOX_HOME", root.join("state"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let payload: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(payload["ok"], false);
    let dir = root.join("state/worlds/snapshots");
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    let stage = dir.join("tmp");
    fs::create_dir(&stage).unwrap();
    let ino = fs::metadata(&stage).unwrap().ino();
    fs::rename(
        stage,
        dir.join(format!(".simbox-stage-v1-{ino:016x}-{:032x}", 1)),
    )
    .unwrap();
    fs::create_dir(dir.join("keep")).unwrap();
    for removed in [1, 0] {
        assert_eq!(cli(root, &["recover-staging"], 0)["removed"], removed);
    }
    assert!(dir.join("keep").exists());
}

#[test]
fn globals_help_and_pairing_errors() {
    let tmp = tempfile::tempdir().unwrap();
    for flag in ["-v", "-vv", "--verbose", "-q", "--quiet", "--debug"] {
        for args in [[flag, "snap", "--help"], ["snap", flag, "--help"]] {
            assert!(
                Command::new(BIN)
                    .args(args)
                    .output()
                    .unwrap()
                    .status
                    .success()
            );
        }
    }
    assert!(
        Command::new(BIN)
            .args(["help", "--help"])
            .output()
            .unwrap()
            .status
            .success()
    );
    for args in [
        vec!["verify", "--world", "dir"],
        vec!["verify", "--spec", "x.simspec"],
        vec!["verify", "--spec=x.simspec"],
    ] {
        let e = cli(tmp.path(), &args, 2);
        assert_eq!(e["type"], "usage");
        assert!(
            e["error"]
                .as_str()
                .unwrap()
                .contains("--spec example.simspec --world")
        );
    }
}

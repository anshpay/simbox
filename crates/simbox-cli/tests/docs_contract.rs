//! Live Rust-side documentation contract tests verifying MCP `tools/list`,
//! Clap subcommands/flags, and the documented native quickstart against the real binary.

use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[cfg(feature = "standalone")]
const BIN: &str = env!("CARGO_BIN_EXE_simbox-v2");
#[cfg(not(feature = "standalone"))]
const BIN: &str = env!("CARGO_BIN_EXE_simbox");

type ToolSpec = (String, Vec<String>);
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn repo_root() -> TestResult<PathBuf> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(2)
        .map(Path::to_path_buf)
        .ok_or_else(|| "cannot locate repository root".into())
}

fn live_mcp_tools() -> TestResult<Vec<ToolSpec>> {
    let mut child = Command::new(BIN)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = child.stdin.take().ok_or("missing stdin")?;
    writeln!(
        input,
        r#"{{"jsonrpc":"2.0","id":1,"method":"initialize","params":{{"protocolVersion":"2025-11-25","capabilities":{{}},"clientInfo":{{"name":"docs-contract","version":"1"}}}}}}"#
    )?;
    writeln!(
        input,
        r#"{{"jsonrpc":"2.0","method":"notifications/initialized"}}"#
    )?;
    writeln!(input, r#"{{"jsonrpc":"2.0","id":2,"method":"tools/list"}}"#)?;
    drop(input);

    let output = child.wait_with_output()?;
    assert!(output.status.success(), "simbox mcp exited non-zero");
    let lines: Vec<Value> = std::str::from_utf8(&output.stdout)?
        .lines()
        .map(serde_json::from_str::<Value>)
        .collect::<Result<_, _>>()?;
    assert_eq!(lines.len(), 2, "expected initialize and tools/list replies");
    let tools = lines[1]["result"]["tools"]
        .as_array()
        .ok_or("tools/list missing result.tools array")?;

    let mut out = Vec::with_capacity(tools.len());
    for tool in tools {
        let name = tool["name"]
            .as_str()
            .ok_or("tool missing string name")?
            .to_owned();
        let required = tool["inputSchema"]["required"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        out.push((name, required));
    }
    Ok(out)
}

#[test]
fn mcp_tools_list_matches_documentation() -> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root()?;
    let live = live_mcp_tools()?;
    let live_names: Vec<String> = live.iter().map(|(name, _)| name.clone()).collect();
    let unique: BTreeSet<&String> = live_names.iter().collect();
    assert_eq!(
        unique.len(),
        live_names.len(),
        "live tools/list contains duplicate tool names"
    );

    let commands_md = fs::read_to_string(root.join("docs/commands.md"))?;
    let start = commands_md
        .find("### simbox mcp\n")
        .ok_or("missing ### simbox mcp in docs/commands.md")?;
    let after = &commands_md[start + "### simbox mcp\n".len()..];
    let end = after.find("\n### ").unwrap_or(after.len());
    let mcp_section = &after[..end];

    let mut documented: Vec<(String, String)> = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in mcp_section.lines() {
        if let Some(rest) = line.strip_prefix("- `")
            && let Some((name, desc)) = rest.split_once("`:")
        {
            if let Some(prev) = current.take() {
                documented.push(prev);
            }
            current = Some((name.to_owned(), desc.to_owned()));
        } else if let Some((_, ref mut desc)) = current
            && line.starts_with("  ")
        {
            desc.push(' ');
            desc.push_str(line.trim());
        }
    }
    if let Some(last) = current {
        documented.push(last);
    }

    let doc_names: Vec<String> = documented.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(
        doc_names, live_names,
        "docs/commands.md MCP tools must exactly match live tools/list"
    );

    let doc_map: BTreeMap<String, String> = documented.into_iter().collect();
    for (name, required) in &live {
        let desc = doc_map
            .get(name)
            .ok_or_else(|| format!("missing description for {name}"))?;
        for param in required {
            assert!(
                desc.contains(&format!("`{param}`")),
                "docs/commands.md entry for MCP tool `{name}` omits required parameter `{param}`"
            );
        }
    }

    for rel in ["README.md", "docs/getting-started.md"] {
        let text = fs::read_to_string(root.join(rel))?;
        for name in &live_names {
            assert!(
                text.contains(&format!("`{name}`")),
                "{rel} missing MCP tool `{name}`"
            );
        }
    }
    Ok(())
}

#[test]
fn documented_native_subcommands_and_flags_match_clap() -> Result<(), Box<dyn std::error::Error>> {
    let root = repo_root()?;
    let commands_md = fs::read_to_string(root.join("docs/commands.md"))?;
    let start = commands_md
        .find("## Native verification & MCP commands")
        .ok_or("missing native section in docs/commands.md")?;
    let after = &commands_md[start..];
    let end = after
        .find("\n## Global options")
        .ok_or("missing Global options boundary in docs/commands.md")?;
    let native_section = &after[..end];

    let mut documented_flags: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut current_cmd: Option<String> = None;
    for line in native_section.lines() {
        if let Some(rest) = line.strip_prefix("### simbox ") {
            let verb = rest.split_whitespace().next().unwrap_or_default();
            current_cmd = Some(verb.to_owned());
            documented_flags.entry(verb.to_owned()).or_default();
        } else if let Some(cmd) = &current_cmd
            && let Some(rest) = line.strip_prefix("- `--")
        {
            let flag_token = rest.split([' ', '`']).next().unwrap_or_default();
            if !flag_token.is_empty()
                && let Some(flags) = documented_flags.get_mut(cmd)
            {
                flags.push(format!("--{flag_token}"));
            }
        }
    }

    let root_help = Command::new(BIN).arg("--help").output()?;
    assert!(root_help.status.success());
    let root_help_text = std::str::from_utf8(&root_help.stdout)?;
    let cmds_start = root_help_text
        .find("Commands:\n")
        .ok_or("missing Commands section in --help")?;
    let cmds_after = &root_help_text[cmds_start + "Commands:\n".len()..];
    let mut live_verbs = BTreeSet::new();
    for line in cmds_after.lines() {
        if line.trim().is_empty() {
            break;
        }
        if let Some(verb) = line.split_whitespace().next() {
            live_verbs.insert(verb.to_owned());
        }
    }

    let doc_verbs: BTreeSet<String> = documented_flags.keys().cloned().collect();
    assert_eq!(
        doc_verbs, live_verbs,
        "documented native subcommands in docs/commands.md must match live Clap --help"
    );

    for (verb, flags) in &documented_flags {
        let args: &[&str] = if verb == "help" {
            &["help"]
        } else {
            &[verb.as_str(), "--help"]
        };
        let help = Command::new(BIN).args(args).output()?;
        assert!(
            help.status.success(),
            "`simbox {}` failed with {:?}",
            args.join(" "),
            help.status.code()
        );
        let help_text = std::str::from_utf8(&help.stdout)?;
        for flag in flags {
            assert!(
                help_text.contains(flag),
                "documented flag `{flag}` for `simbox {verb}` missing from live --help"
            );
        }
    }
    Ok(())
}

#[test]
fn documented_native_quickstart_executes_cleanly() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = tempfile::tempdir()?;
    let simbox_home = tmp.path().join("home");
    let work = tmp.path().join("demo");
    fs::create_dir(&work)?;

    let init = Command::new(BIN)
        .current_dir(&work)
        .env("SIMBOX_HOME", &simbox_home)
        .arg("init-spec")
        .output()?;
    assert!(
        init.status.success(),
        "init-spec failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let verify_json = Command::new(BIN)
        .current_dir(&work)
        .env("SIMBOX_HOME", &simbox_home)
        .args([
            "verify",
            "--spec",
            "example.simspec",
            "--world",
            "example.simspec.world",
            "--json",
        ])
        .output()?;
    assert!(verify_json.status.success());
    assert!(
        verify_json.stderr.is_empty(),
        "--json mode should not print human summary to stderr"
    );
    let parsed: Value = serde_json::from_slice(&verify_json.stdout)?;
    assert_eq!(parsed["passed"], true);

    let verify_human = Command::new(BIN)
        .current_dir(&work)
        .env("SIMBOX_HOME", &simbox_home)
        .args([
            "verify",
            "--spec",
            "example.simspec",
            "--world",
            "example.simspec.world",
        ])
        .output()?;
    assert!(verify_human.status.success());
    assert!(verify_human.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&verify_human.stderr).contains("PASS"),
        "non-JSON verify should print PASS summary to stderr"
    );
    Ok(())
}

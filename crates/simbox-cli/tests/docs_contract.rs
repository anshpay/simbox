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

struct ToolSpec {
    name: String,
    required: BTreeSet<String>,
    optional: BTreeSet<String>,
}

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
        let required: BTreeSet<String> = tool["inputSchema"]["required"]
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let all_props: BTreeSet<String> = tool["inputSchema"]["properties"]
            .as_object()
            .map(|map| map.keys().cloned().collect())
            .unwrap_or_default();
        let optional = all_props.difference(&required).cloned().collect();
        out.push(ToolSpec {
            name,
            required,
            optional,
        });
    }
    Ok(out)
}

fn extract_backticks(s: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut rest = s;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        if let Some(end) = after.find('`') {
            out.insert(after[..end].to_owned());
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    out
}

fn parse_doc_mcp_params(desc: &str) -> (BTreeSet<String>, BTreeSet<String>) {
    let Some(open) = desc.rfind('(') else {
        return (BTreeSet::new(), BTreeSet::new());
    };
    let Some(close) = desc[open..].find(')') else {
        return (BTreeSet::new(), BTreeSet::new());
    };
    let inner = &desc[open + 1..open + close];
    if let Some((req_part, opt_part)) = inner.split_once("optional ") {
        (extract_backticks(req_part), extract_backticks(opt_part))
    } else {
        (extract_backticks(inner), BTreeSet::new())
    }
}

fn parse_clap_long_flags(help_text: &str) -> BTreeSet<String> {
    let mut flags = BTreeSet::new();
    let Some(start) = help_text.find("Options:\n") else {
        return flags;
    };
    let after = &help_text[start + "Options:\n".len()..];
    for line in after.lines() {
        if line.trim().is_empty() {
            break;
        }
        for token in line.split_whitespace() {
            if let Some(rest) = token.strip_prefix("--") {
                let name = rest.trim_end_matches([',', ':']);
                if !name.is_empty() && !matches!(name, "help" | "version" | "json") {
                    flags.insert(format!("--{name}"));
                }
                break;
            }
        }
    }
    flags
}

fn extract_quickstart_commands(markdown: &str) -> Vec<Vec<String>> {
    let mut in_bash = false;
    let mut block: Vec<String> = Vec::new();
    for line in markdown.lines() {
        let trimmed = line.trim();
        if !in_bash {
            if trimmed == "```bash" {
                in_bash = true;
                block.clear();
            }
            continue;
        }
        if trimmed == "```" {
            in_bash = false;
            if block.iter().any(|l| l == "simbox init-spec") {
                return block
                    .iter()
                    .filter(|l| l.starts_with("simbox "))
                    .map(|l| l.split_whitespace().map(str::to_owned).collect())
                    .collect();
            }
            continue;
        }
        block.push(trimmed.to_owned());
    }
    Vec::new()
}

#[test]
fn mcp_tools_list_matches_documentation() -> TestResult {
    let root = repo_root()?;
    let live = live_mcp_tools()?;
    let live_names: Vec<String> = live.iter().map(|t| t.name.clone()).collect();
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
            && let Some((name, desc)) = rest.split_once("`: ")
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
    for tool in &live {
        let desc = doc_map
            .get(&tool.name)
            .ok_or_else(|| format!("missing description for {}", tool.name))?;
        let (doc_required, doc_optional) = parse_doc_mcp_params(desc);
        assert_eq!(
            doc_required, tool.required,
            "docs/commands.md required params for MCP tool `{}` drifted from live schema",
            tool.name
        );
        assert_eq!(
            doc_optional, tool.optional,
            "docs/commands.md optional params for MCP tool `{}` drifted from live schema",
            tool.name
        );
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
fn documented_native_subcommands_and_flags_match_clap() -> TestResult {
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

    let mut documented_flags: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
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
                flags.insert(format!("--{flag_token}"));
            }
        }
    }

    let root_help = Command::new(BIN).arg("help").output()?;
    assert!(root_help.status.success());
    let root_help_text = std::str::from_utf8(&root_help.stdout)?;
    let cmds_start = root_help_text
        .find("Commands:\n")
        .ok_or("missing Commands section in help")?;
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
        "documented native subcommands in docs/commands.md must match live Clap help"
    );

    for (verb, doc_flags) in &documented_flags {
        let args: &[&str] = if verb == "help" {
            &["help"]
        } else {
            &["help", verb.as_str()]
        };
        let help = Command::new(BIN).args(args).output()?;
        assert!(
            help.status.success(),
            "`simbox {}` failed with {:?}",
            args.join(" "),
            help.status.code()
        );
        let help_text = std::str::from_utf8(&help.stdout)?;
        let live_flags = if verb == "help" {
            BTreeSet::new()
        } else {
            parse_clap_long_flags(help_text)
        };
        assert_eq!(
            doc_flags, &live_flags,
            "documented flags for `simbox {verb}` in docs/commands.md must exactly match live Clap help"
        );
    }
    Ok(())
}

#[test]
fn documented_native_quickstart_executes_cleanly() -> TestResult {
    let root = repo_root()?;
    let readme_cmds = extract_quickstart_commands(&fs::read_to_string(root.join("README.md"))?);
    let getting_started_cmds =
        extract_quickstart_commands(&fs::read_to_string(root.join("docs/getting-started.md"))?);
    assert_eq!(
        readme_cmds, getting_started_cmds,
        "README.md and docs/getting-started.md native quickstarts must stay in sync"
    );
    assert_eq!(
        readme_cmds.len(),
        2,
        "expected init-spec and verify commands in native quickstart: {readme_cmds:?}"
    );

    let tmp = tempfile::tempdir()?;
    let simbox_home = tmp.path().join("home");
    let work = tmp.path().join("demo");
    fs::create_dir(&work)?;

    let init_args = &readme_cmds[0][1..];
    let init = Command::new(BIN)
        .current_dir(&work)
        .env("SIMBOX_HOME", &simbox_home)
        .args(init_args)
        .output()?;
    assert!(
        init.status.success(),
        "documented quickstart `{}` failed: {}",
        readme_cmds[0].join(" "),
        String::from_utf8_lossy(&init.stderr)
    );

    let verify_args = &readme_cmds[1][1..];
    let verify_json = Command::new(BIN)
        .current_dir(&work)
        .env("SIMBOX_HOME", &simbox_home)
        .args(verify_args)
        .output()?;
    assert!(
        verify_json.status.success(),
        "documented quickstart `{}` failed: {}",
        readme_cmds[1].join(" "),
        String::from_utf8_lossy(&verify_json.stderr)
    );
    assert!(
        verify_json.stderr.is_empty(),
        "--json mode should not print human summary to stderr"
    );
    let parsed: Value = serde_json::from_slice(&verify_json.stdout)?;
    assert_eq!(parsed["passed"], true);

    let verify_human_args: Vec<&str> = verify_args
        .iter()
        .map(String::as_str)
        .filter(|arg| *arg != "--json")
        .collect();
    let verify_human = Command::new(BIN)
        .current_dir(&work)
        .env("SIMBOX_HOME", &simbox_home)
        .args(&verify_human_args)
        .output()?;
    assert!(verify_human.status.success());
    assert!(verify_human.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&verify_human.stderr).contains("PASS"),
        "non-JSON verify should print PASS summary to stderr"
    );

    // Exercise the documented failure check: flip /sync/enabled to false.
    let settings_path = work.join("example.simspec.world/settings.json");
    let settings_text = fs::read_to_string(&settings_path)?;
    let mut settings: Value = serde_json::from_str(&settings_text)?;
    settings["sync"]["enabled"] = Value::Bool(false);
    fs::write(&settings_path, serde_json::to_vec_pretty(&settings)?)?;

    let verify_fail = Command::new(BIN)
        .current_dir(&work)
        .env("SIMBOX_HOME", &simbox_home)
        .args(verify_args)
        .output()?;
    assert_eq!(
        verify_fail.status.code(),
        Some(1),
        "expected exit 1 after setting /sync/enabled to false"
    );
    let failed_json: Value = serde_json::from_slice(&verify_fail.stdout)?;
    assert_eq!(failed_json["passed"], false);
    assert!(
        String::from_utf8_lossy(&verify_fail.stdout).contains("/sync/enabled"),
        "expected /sync/enabled JSON Pointer in failure output: {}",
        String::from_utf8_lossy(&verify_fail.stdout)
    );
    Ok(())
}

#[test]
fn native_cli_parser_edge_cases_match_documented_contract() -> TestResult {
    // Passing controls: --json before and after subcommand, --json help.
    let mut mcp = Command::new(BIN)
        .args(["--json", "mcp", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut input = mcp.stdin.take().ok_or("missing stdin")?;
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
    let mcp_out = mcp.wait_with_output()?;
    assert!(mcp_out.status.success(), "--json mcp --json should exit 0");

    let json_help = Command::new(BIN).args(["--json", "help"]).output()?;
    assert!(json_help.status.success(), "--json help should exit 0");

    // Failing controls: duplicate --json in one scope, help --json, unquoted negative value,
    // and non-loopback / zero-port / IPv4-mapped / non-numeric-scoped upstream addresses.
    let rejected: &[&[&str]] = &[
        &["mcp", "--json", "--json"],
        &["--json", "--json", "mcp"],
        &["help", "--json"],
        &["snap", "/does-not-exist", "--epoch-ms", "-1"],
        &["chaos", "--upstream", "127.0.0.1:0", "--cmd", "true"],
        &["chaos", "--upstream", "192.0.2.1:8000", "--cmd", "true"],
        &[
            "chaos",
            "--upstream",
            "[::ffff:127.0.0.1]:9000",
            "--cmd",
            "true",
        ],
        &["chaos", "--upstream", "[::1%eth0]:9000", "--cmd", "true"],
    ];
    for args in rejected {
        let out = Command::new(BIN).args(*args).output()?;
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected exit 2 for `simbox {}`, got {:?}",
            args.join(" "),
            out.status.code()
        );
    }
    Ok(())
}

#[test]
fn mobile_subcommands_and_flags_match_the_reference() -> TestResult {
    let docs = fs::read_to_string(repo_root()?.join("docs/commands.md"))?;
    let section = docs
        .split_once("### simbox driver\n")
        .ok_or("missing driver section")?
        .1
        .split_once("\n### ")
        .ok_or("missing section boundary")?
        .0;
    let help = Command::new(BIN).args(["help", "driver"]).output()?;
    assert!(help.status.success());
    let commands = std::str::from_utf8(&help.stdout)?
        .split_once("Commands:\n")
        .ok_or("missing driver operations")?
        .1;
    for line in commands.lines().take_while(|line| !line.is_empty()) {
        let operation = line.split_whitespace().next().ok_or("empty command")?;
        if operation == "help" {
            continue;
        }
        assert!(
            section.contains(&format!("simbox driver {operation}")),
            "missing {operation}"
        );
        let help = Command::new(BIN)
            .args(["help", "driver", operation])
            .output()?;
        assert!(help.status.success());
        for flag in parse_clap_long_flags(std::str::from_utf8(&help.stdout)?) {
            assert!(section.contains(&flag), "missing {operation} option {flag}");
        }
    }
    Ok(())
}

#[test]
fn every_documented_driver_example_parses_with_clap() -> TestResult {
    let docs = fs::read_to_string(repo_root()?.join("docs/commands.md"))?;
    let identity =
        r#"{"kind":"android","avd_name":"pixel9","serial":"emulator-5554","transport_id":"1"}"#;
    let digest = "a".repeat(64);
    let mut operations = BTreeSet::new();
    // Inline code can span lines (notably the restore command).
    for example in docs
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|s| s.starts_with("simbox driver "))
    {
        let args = example.split_whitespace().map(|token| match token {
            r#""$identity""# => identity,
            r#""$digest""# => &digest,
            other => other,
        });
        let parsed = simbox_cli::command()
            .try_get_matches_from(args)
            .map_err(|e| format!("invalid example `{example}`: {e}"))?;
        let operation = parsed
            .subcommand_matches("driver")
            .and_then(clap::ArgMatches::subcommand_name)
            .ok_or("missing driver operation")?;
        operations.insert(operation.to_owned());
    }
    let command = simbox_cli::command();
    let driver = command
        .find_subcommand("driver")
        .ok_or("missing driver command")?;
    for operation in driver.get_subcommands() {
        assert!(
            operations.contains(operation.get_name()),
            "missing example for {}",
            operation.get_name()
        );
    }
    Ok(())
}

#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod driver;
mod mcp;
mod play;

use clap::{CommandFactory, FromArgMatches, Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use simbox_verify::{
    Error, Result, bisect, diff, equiv, read_json,
    recording::Step,
    session, shrink,
    spec::{self, PinnedSpec},
};
use std::{
    env,
    ffi::OsString,
    io::{self, IsTerminal, Write},
    net::SocketAddr,
    path::PathBuf,
    process::ExitCode,
};

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(
    version,
    about = "Compare local worlds and verify pinned invariants",
    after_help = "Exit 0 for success, 1 for a difference or uncertain boundary, 2 for an error."
)]
struct Cli {
    /// Emit a single compact JSON result to stdout.
    #[arg(long, global = true)]
    json: bool,
    // Accepted for parity with Python. Native reports have no logging stream.
    #[arg(short, long, global = true, hide = true, action = clap::ArgAction::Count)]
    verbose: u8,
    #[arg(short, long, global = true, hide = true)]
    quiet: bool,
    #[arg(long, global = true, hide = true)]
    debug: bool,
    #[command(subcommand)]
    command: Action,
}

fn trials() -> u32 {
    1
}

#[derive(Debug, Clone, Deserialize, clap::Args)]
#[serde(deny_unknown_fields)]
struct Rule {
    /// Loopback HTTP service, such as 127.0.0.1:9000.
    #[arg(long)]
    pub upstream: SocketAddr,
    #[arg(long, default_value="drop_after_commit",value_parser=["drop_after_commit"])]
    #[serde(default = "drop_after_commit")]
    pub fault: String,
    #[arg(long, default_value = "/")]
    #[serde(default = "prefix")]
    pub path_prefix: String,
    #[arg(long, default_value = "POST")]
    #[serde(default = "post")]
    pub method: String,
    #[arg(long, default_value_t = 1)]
    #[serde(default = "one")]
    pub count: u32,
    #[arg(long, default_value_t = 0)]
    #[serde(default)]
    pub seed: u64,
    #[arg(long, default_value_t = 0)]
    #[serde(default)]
    pub epoch_ms: i64,
}

fn drop_after_commit() -> String {
    "drop_after_commit".into()
}
fn prefix() -> String {
    "/".into()
}
fn post() -> String {
    "POST".into()
}
fn one() -> u32 {
    1
}

impl Rule {
    fn checked(self) -> Result<session::Rule> {
        if self.fault != "drop_after_commit" {
            return Err(Error::Invalid("unsupported fault".into()));
        }
        Ok(session::Rule {
            upstream: self.upstream,
            path_prefix: self.path_prefix,
            method: self.method,
            count: self.count,
            seed: self.seed,
            epoch_ms: self.epoch_ms,
        })
    }
}

#[derive(Subcommand, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    /// Remove abandoned snapshot and fork staging directories.
    #[serde(skip)]
    RecoverStaging,
    /// Capture a quiescent directory in the private world store.
    #[serde(rename = "world_snap")]
    Snap {
        world: PathBuf,
        #[arg(long, default_value_t = 0)]
        #[serde(default)]
        epoch_ms: i64,
    },
    /// Create a writable fork of a sealed snapshot.
    #[serde(rename = "world_fork")]
    Fork {
        digest: String,
        #[arg(long)]
        label: String,
    },
    /// Run a client through a loopback HTTP proxy. Read SIMBOX_PROXY in the client.
    #[serde(skip)]
    Chaos {
        #[command(flatten)]
        rule: Rule,
        #[arg(long, required = true, value_name = "ARGV")]
        cmd: Vec<String>,
    },
    /// Find the first semantic difference between snapshots.
    Diff { world_a: PathBuf, world_b: PathBuf },
    /// Check a snapshot against a pinned TOML .simspec.
    Verify {
        #[arg(long)]
        spec: PathBuf,
        /// Trusted SHA-256 (otherwise read FILE.simspec.sha256).
        #[arg(long)]
        spec_sha256: Option<String>,
        #[arg(long)]
        world: PathBuf,
        /// Pre-upgrade snapshot for preservation rules.
        #[arg(long)]
        before: Option<PathBuf>,
    },
    /// Run trusted commands with identical input worlds and SIMBOX_SEED.
    Equiv {
        #[arg(long)]
        from: PathBuf,
        /// Baseline executable and separate arguments, e.g. --old python3 x.py add
        #[arg(long, required = true, value_name = "ARGV")]
        old: Vec<String>,
        /// Candidate executable and separate arguments, e.g. --new python3 x.py add
        #[arg(long, required = true, value_name = "ARGV")]
        new: Vec<String>,
        #[arg(long)]
        spec: Option<PathBuf>,
        #[arg(long, requires = "spec")]
        spec_sha256: Option<String>,
        #[arg(long, default_value_t = 0)]
        #[serde(default)]
        seed: u64,
    },
    /// Minimize a JSON action/fault array. Exit 1 with {"failure_id":"..."} to reproduce.
    Shrink {
        #[arg(long)]
        trace: PathBuf,
        #[arg(long, required = true, value_name = "ARGV")]
        cmd: Vec<String>,
        /// Trials per probe. All must reproduce the same failure.
        #[arg(long, default_value_t = 1)]
        #[serde(default = "trials")]
        retries: u32,
    },
    /// Locate the first failing revision in a pinned, ordered snapshot history.
    Bisect {
        #[arg(long)]
        history: PathBuf,
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        spec_sha256: Option<String>,
    },
    /// Create a starter spec, SHA-256 sidecar and example world.
    #[serde(skip)]
    InitSpec {
        #[arg(default_value = "example.simspec")]
        file: PathBuf,
    },
    /// Probe, route and manage explicitly selected mobile devices.
    #[command(subcommand)]
    Driver(driver::Driver),
    /// Play recorded movement into the motion sensors of a running virtual phone.
    #[serde(skip)]
    Play {
        /// Recording file, one JSON object per line.
        recording: PathBuf,
        /// Which recorded movement to play: still, tilt or walk.
        #[arg(value_parser = driver::keyword::<Step>)]
        step: Step,
        /// Virtual device name. Only needed when several are running.
        #[arg(long, value_name = "NAME")]
        device: Option<String>,
    },
    /// Serve trusted local MCP clients over newline-delimited JSON-RPC.
    #[serde(skip)]
    Mcp,
}

struct Report {
    ok: bool,
    data: Value,
    summary: String,
}

impl Report {
    fn new(ok: bool, data: impl Serialize, summary: impl Into<String>) -> Result<Self> {
        Ok(Self {
            ok,
            data: serde_json::to_value(data)?,
            summary: summary.into(),
        })
    }
    fn print(&self, probe: bool) -> io::Result<()> {
        let mut stderr = io::stderr().lock();
        let color = stderr.is_terminal() && env::var_os("NO_COLOR").is_none();
        let tag = if probe {
            "INFO"
        } else {
            match (self.ok, color) {
                (true, true) => "\x1b[32mPASS\x1b[0m",
                (false, true) => "\x1b[31mFAIL\x1b[0m",
                (true, false) => "PASS",
                (false, false) => "FAIL",
            }
        };
        writeln!(stderr, "{tag}  {}", self.summary.escape_debug())?;
        if let Some(d) = self.data.get("first_difference").filter(|v| v.is_object()) {
            let mut parts = Vec::new();
            for k in ["path", "table", "key", "column", "pointer"] {
                if let Some(v) = d.get(k) {
                    parts.push(
                        v.as_str()
                            .map(|s| s.escape_debug().to_string())
                            .unwrap_or_else(|| v.to_string()),
                    );
                }
            }
            writeln!(
                stderr,
                "  {}  {}",
                d["kind"].as_str().unwrap_or_default(),
                parts.join("  ")
            )?;
            for (sign, key) in [("-", "expected"), ("+", "actual")] {
                if let Some(value) = d.get(key) {
                    writeln!(stderr, "  {sign} {value}")?;
                }
            }
        }
        Ok(())
    }
}

impl Action {
    fn execute(self) -> Result<Report> {
        match self {
            Self::RecoverStaging => {
                let removed = session::recover_staging()?;
                Report::new(
                    true,
                    json!({"ok":true,"removed":removed}),
                    format!("Removed {removed} abandoned stages"),
                )
            }
            Self::Snap { world, epoch_ms } => {
                let r = session::snap(&world, epoch_ms)?;
                Report::new(
                    true,
                    &r,
                    format!("Captured {} entries in {}", r.entries, r.digest),
                )
            }
            Self::Fork { digest, label } => {
                let r = session::fork(&digest, &label)?;
                Report::new(
                    true,
                    &r,
                    format!("Forked {} into {}", r.parent_digest, r.path.display()),
                )
            }
            Self::Chaos { rule, cmd } => {
                let r = session::chaos(rule.checked()?, &cmd)?;
                Report::new(
                    r.passed,
                    &r,
                    format!(
                        "Dropped {} responses at seed {}, client exit {}",
                        r.drops, r.seed, r.exit_code
                    ),
                )
            }
            Self::Diff { world_a, world_b } => {
                let d = diff::diff(
                    &session::resolve_world(&world_a)?,
                    &session::resolve_world(&world_b)?,
                )?;
                Report::new(
                    d.equivalent,
                    &d,
                    if d.equivalent {
                        "Worlds match"
                    } else {
                        "Worlds differ"
                    },
                )
            }
            Self::Verify {
                spec,
                spec_sha256,
                world,
                before,
            } => {
                let spec = PinnedSpec::load(&spec, spec_sha256.as_deref())?;
                let r = session::verify(
                    &spec,
                    &session::resolve_world(&world)?,
                    before
                        .as_deref()
                        .map(session::resolve_world)
                        .transpose()?
                        .as_deref(),
                )?;
                Report::new(
                    r.receipt.passed,
                    &r,
                    format!(
                        "Spec {}  world {}",
                        r.receipt.spec_sha256, r.receipt.world_sha256
                    ),
                )
            }
            Self::Equiv {
                from,
                old,
                new,
                spec,
                spec_sha256,
                seed,
            } => {
                if spec.is_none() && spec_sha256.is_some() {
                    return Err(Error::Invalid("spec_sha256 requires spec".into()));
                }
                let pinned = spec
                    .map(|p| PinnedSpec::load(&p, spec_sha256.as_deref()))
                    .transpose()?;
                let r = equiv::equiv(
                    &session::resolve_world(&from)?,
                    &old,
                    &new,
                    pinned.as_ref(),
                    seed,
                )?;
                Report::new(
                    r.equivalent,
                    &r,
                    format!("Rewrite comparison at seed {seed}"),
                )
            }
            Self::Shrink {
                trace,
                cmd,
                retries,
            } => {
                let r = shrink::shrink(read_json(&trace)?, &cmd, retries)?;
                Report::new(
                    true,
                    &r,
                    format!(
                        "{}  {} → {} steps in {} probes, {:.1}% failures\n{}",
                        r.failure_id,
                        r.original_steps,
                        r.trace.len(),
                        r.probes,
                        100. * r.fail_rate,
                        json!(r.trace)
                    ),
                )
            }
            Self::Bisect {
                history,
                spec,
                spec_sha256,
            } => {
                let r =
                    bisect::bisect(&history, &PinnedSpec::load(&spec, spec_sha256.as_deref())?)?;
                let name = |rev: &Option<bisect::Revision>| {
                    rev.as_ref()
                        .map(|v| v.revision.clone())
                        .unwrap_or_else(|| "?".into())
                };
                Report::new(
                    r.verdict == bisect::Verdict::Exact,
                    &r,
                    format!(
                        "{:?}  {} → {} in {} probes",
                        r.verdict,
                        name(&r.last_good),
                        name(&r.first_bad),
                        r.probes
                    ),
                )
            }
            Self::InitSpec { file } => {
                let r = spec::init_spec(&file)?;
                Report::new(
                    true,
                    &r,
                    format!(
                        "Created {} and pin {}. Verify with --spec {} --world {}",
                        file.display(),
                        r.spec_sha256,
                        file.display(),
                        r.world.display()
                    ),
                )
            }
            Self::Driver(command) => command.execute(),
            Self::Play {
                recording,
                step,
                device,
            } => play::play(&recording, step, device.as_deref()),
            Self::Mcp => {
                mcp::serve()?;
                Report::new(true, Value::Null, "")
            }
        }
    }
}

// Expand command groups into repeated --old=VALUE etc. before clap parses.
// Child flags remain literal argv, without invoking a shell or splitting strings.
fn argv(args: Vec<OsString>, command: &clap::Command) -> Vec<OsString> {
    // Use the declared chaos options as boundaries even after --cmd. A
    // missing boundary can silently weaken a fault rule. Other verbs may
    // legitimately pass the same flags to their child commands.
    let mut boundaries = vec![
        "old",
        "new",
        "cmd",
        "json",
        "from",
        "seed",
        "spec",
        "spec-sha256",
        "trace",
        "retries",
    ];
    let verb = args
        .iter()
        .skip(1)
        .find(|arg| !arg.as_encoded_bytes().starts_with(b"-"));
    if verb.is_some_and(|arg| arg == "help")
        && args.last().is_some_and(|a| a == "--help" || a == "-h")
    {
        return args
            .into_iter()
            .take_while(|a| a != "--help" && a != "-h")
            .collect();
    }
    if verb.is_some_and(|arg| arg == "chaos")
        && let Some(chaos) = command.find_subcommand("chaos")
    {
        boundaries.extend(chaos.get_arguments().filter_map(clap::Arg::get_long));
    }
    let mut out = Vec::new();
    let mut iter = args.into_iter().peekable();
    while let Some(arg) = iter.next() {
        if matches!(arg.to_str(), Some("--old" | "--new" | "--cmd")) {
            let mut empty = true;
            while let Some(next) = iter.peek() {
                let option = next
                    .to_str()
                    .and_then(|s| s.strip_prefix("--"))
                    .and_then(|s| s.split('=').next());
                if option.is_some_and(|name| boundaries.contains(&name)) {
                    break;
                }
                let mut item = arg.clone();
                item.push("=");
                item.push(next);
                out.push(item);
                iter.next();
                empty = false;
            }
            if !empty {
                continue;
            }
        }
        out.push(arg);
    }
    out
}

/// Text from files and devices must not control the terminal. Quotes and
/// backslashes stay as they are, so a printed command can be pasted.
fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\n' | '"' | '\'' | '\\') {
            out.push(c);
        } else {
            out.extend(c.escape_debug());
        }
    }
    out
}

fn error(json_output: bool, kind: &str, msg: &str) -> ExitCode {
    if json_output {
        let _ = writeln!(
            io::stdout(),
            "{}",
            json!({"ok":false,"type":kind,"error":msg})
        );
    } else {
        let _ = writeln!(io::stderr().lock(), "error: {}", printable(msg));
    }
    ExitCode::from(2)
}

// A launcher can redirect stderr into the same full pipe that stopped MCP.
// Attempt the final diagnostic once, without waiting for the client to read.
fn mcp_error(message: &str) -> ExitCode {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};

    let stderr = io::stderr();
    if let Ok(flags) = fcntl_getfl(&stderr)
        && fcntl_setfl(&stderr, flags | OFlags::NONBLOCK).is_ok()
    {
        let _ = rustix::io::write(&stderr, format!("error: {message}\n").as_bytes());
        let _ = fcntl_setfl(&stderr, flags);
    }
    ExitCode::from(2)
}

/// The native argument grammar, available without executing a command.
pub fn command() -> clap::Command {
    Cli::command()
}

pub fn run(name: &'static str) -> ExitCode {
    // SAFETY: install the constant ignore disposition, never a Rust callback.
    // EFBIG can then unwind staged writes normally under RLIMIT_FSIZE.
    #[cfg(unix)]
    #[allow(unsafe_code)]
    unsafe {
        libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
    }
    let mut args = env::args_os().collect::<Vec<_>>();
    if args.len() == 1 {
        args.push("--help".into());
    }
    let json = args.iter().any(|a| a == "--json");
    let command = command().name(name);
    let args = argv(args, &command);
    let verifying = args
        .iter()
        .skip(1)
        .find(|a| !a.as_encoded_bytes().starts_with(b"-"))
        .is_some_and(|a| a == "verify");
    let parsed = command
        .try_get_matches_from(args)
        .and_then(|m| Cli::from_arg_matches(&m));
    let cli = match parsed {
        Ok(c) => c,
        Err(e) if verifying && e.kind() == clap::error::ErrorKind::MissingRequiredArgument => {
            return error(
                json,
                "usage",
                "Native verification needs both --spec and --world. Run simbox init-spec, then simbox verify --spec example.simspec --world example.simspec.world.",
            );
        }
        Err(e) if e.use_stderr() && json => return error(true, "usage", &e.to_string()),
        Err(e) => {
            if let Err(err) = e.print()
                && !e.use_stderr()
            {
                if err.kind() == io::ErrorKind::BrokenPipe {
                    return ExitCode::from(141);
                }
                let _ = writeln!(io::stderr().lock(), "error: cannot write to stdout: {err}");
                return ExitCode::FAILURE;
            }
            return ExitCode::from(e.exit_code() as u8);
        }
    };
    let probe = matches!(cli.command, Action::Driver(driver::Driver::Probe));
    let mobile = matches!(cli.command, Action::Driver(_));
    let mcp = matches!(cli.command, Action::Mcp);
    match cli.command.execute() {
        Ok(_) if mcp => ExitCode::SUCCESS,
        Ok(report) => {
            if cli.json {
                if writeln!(io::stdout(), "{}", report.data).is_err() {
                    return ExitCode::from(2);
                }
            } else {
                // A failed diagnostic must not change the verification outcome.
                let _ = report.print(probe);
                if mobile {
                    let _ = writeln!(io::stderr().lock(), "{:#}", report.data);
                }
            }
            ExitCode::from(u8::from(!report.ok))
        }
        Err(e) if mcp => mcp_error(&e.to_string()),
        Err(Error::Driver(e)) => {
            let (status, payload) = driver::failure(&e);
            if cli.json {
                let _ = writeln!(io::stdout(), "{payload}");
            } else {
                let _ = writeln!(io::stderr().lock(), "error: {}", printable(&e.to_string()));
                if let Some(hint) = e.hint {
                    let _ = writeln!(io::stderr().lock(), "{}", printable(&hint));
                }
                if let Some(details) = payload.get("details") {
                    let _ = writeln!(io::stderr().lock(), "{details:#}");
                }
            }
            ExitCode::from(status)
        }
        Err(e) => error(cli.json, "verification", &e.to_string()),
    }
}

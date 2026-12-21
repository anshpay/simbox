#![deny(unsafe_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]
fn main() -> std::process::ExitCode {
    #[cfg(feature = "python-compat")]
    if let Some(error) = compat::legacy() {
        use std::io::{self, Write};
        let _ = writeln!(
            io::stderr().lock(),
            "Cannot run the legacy Simbox CLI in this virtual environment ({error})"
        );
        return std::process::ExitCode::from(2);
    }
    simbox_cli::run("simbox")
}

#[cfg(feature = "python-compat")]
mod compat {
    use std::{env, ffi::OsString, io, os::unix::process::CommandExt, process::Command};

    fn native(verb: &str, args: &[OsString]) -> bool {
        matches!(
            verb,
            "recover-staging"
                | "snap"
                | "fork"
                | "chaos"
                | "diff"
                | "equiv"
                | "bisect"
                | "shrink"
                | "driver"
                | "mcp"
                | "init-spec"
                | "help"
        ) || (verb == "verify"
            && args.iter().enumerate().any(|(i, v)| {
                let spec = if v == "--spec" {
                    args.get(i + 1).and_then(|a| a.to_str())
                } else {
                    v.to_str().and_then(|a| a.strip_prefix("--spec="))
                };
                if spec.is_some_and(|s| s.ends_with(".simspec")) {
                    return true;
                }
                matches!(
                    v.to_string_lossy().split('=').next(),
                    Some("--world" | "--spec-sha256" | "--before")
                )
            }))
    }

    // Only wheel builds opt in. Locate the environment via the real executable
    // (never argv[0], PATH, VIRTUAL_ENV or the working directory).
    pub fn legacy() -> Option<io::Error> {
        let mut args = env::args_os().skip(1).collect::<Vec<_>>();
        let verb = args
            .iter()
            .position(|arg| !arg.as_encoded_bytes().starts_with(b"-"));
        if let Some(i) = verb {
            let name = args[i].to_str()?;
            // Only translate plain command paths. Never forward options or
            // trailing child arguments from a help request to a Python verb.
            let path = &args[i + 1..];
            if name == "help"
                && !path.is_empty()
                && path
                    .iter()
                    .all(|a| a.to_str().is_some_and(|s| !s.starts_with('-')))
                && path[0] != "verify"
                && !native(path[0].to_str()?, path)
            {
                args.remove(i);
                args.push("--help".into());
            } else if native(name, &args) {
                return None;
            }
        }
        let exe = match env::current_exe().and_then(|p| p.canonicalize()) {
            Ok(p) => p,
            Err(e) => return Some(e),
        };
        let bin = exe.parent()?;
        if !bin.ends_with("bin") || !bin.parent()?.join("pyvenv.cfg").is_file() {
            // A bare Cargo build can still show native help without Python.
            return verb.map(|_| io::Error::other("expected a virtual environment"));
        }
        // The installed module owns root help, version and global flags,
        // including invocations without a positional command.
        Some(
            Command::new(bin.join("python"))
                .args(["-I", "-m", "simbox"])
                .args(args)
                .exec(),
        )
    }
}

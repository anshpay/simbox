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
            "snap"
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
            && args.iter().any(|v| {
                matches!(
                    v.to_string_lossy().split('=').next(),
                    Some("--world" | "--spec-sha256" | "--before")
                )
            }))
    }

    // Only wheel builds opt in. Locate the environment via the real executable
    // (never argv[0], PATH, VIRTUAL_ENV or the working directory).
    pub fn legacy() -> Option<io::Error> {
        let args = env::args_os().skip(1).collect::<Vec<_>>();
        let verb = args
            .iter()
            .find(|arg| !arg.as_encoded_bytes().starts_with(b"-"));
        if let Some(arg) = verb
            && native(arg.to_str()?, &args)
        {
            return None;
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

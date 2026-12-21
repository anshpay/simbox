//! Trusted local argv only. World copies isolate data, not host permissions.
use crate::{Error, Result, file_sha256, invalid};
use rustix::{
    fs::{OFlags, fcntl_setfl},
    process::{Pid, Signal, kill_process_group},
};
use sha2::{Digest, Sha256};
use std::{
    cell::RefCell,
    env,
    fs::File,
    io::{self, Read},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const MAX_OUTPUT: usize = 64 * 1024;
const LIMIT: Duration = Duration::from_secs(30);

thread_local! {
    static CANCELLATION: RefCell<Option<Arc<AtomicBool>>> = const { RefCell::new(None) };
}

/// Scope cancellation to the current synchronous request, including all
/// replay probes. Other sessions and standalone commands remain independent.
pub fn with_cancellation<T>(flag: Arc<AtomicBool>, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<Arc<AtomicBool>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CANCELLATION.replace(self.0.take());
        }
    }
    let _restore = Restore(CANCELLATION.replace(Some(flag)));
    run()
}

fn check_cancelled() -> Result<()> {
    if CANCELLATION.with_borrow(|flag| flag.as_ref().is_some_and(|f| f.load(Ordering::Relaxed))) {
        return Err(Error::Command("request cancelled".into()));
    }
    Ok(())
}

fn program(args: &[String], cwd: &Path) -> Result<PathBuf> {
    let name = args
        .first()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| invalid("empty command"))?;
    let path = Path::new(name);
    if path.components().count() > 1 {
        let local = cwd.join(path);
        return Ok(if local.is_file() {
            local
        } else {
            path.canonicalize()?
        });
    }
    let paths = env::var_os("PATH").unwrap_or_default();
    env::split_paths(&paths)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(name))
        .find(|path| path.is_file())
        .ok_or_else(|| Error::Command(format!("executable {name:?} not found in PATH")))
}

pub(crate) fn identity(args: &[String], cwd: &Path) -> Result<String> {
    let exe = program(args, cwd)?.canonicalize()?;
    let mut hash = Sha256::new();
    hash.update(serde_json::to_vec(args)?);
    hash.update(file_sha256(&exe)?);
    for (i, arg) in args.iter().enumerate().skip(1) {
        let path = cwd.join(arg);
        if path.is_file() {
            hash.update((i as u64).to_be_bytes());
            hash.update(file_sha256(&path.canonicalize()?)?);
        }
    }
    Ok(hex::encode(hash.finalize()))
}

struct Group(Child);
impl Drop for Group {
    fn drop(&mut self) {
        if let Some(pid) = Pid::from_raw(self.0.id() as i32) {
            let _ = kill_process_group(pid, Signal::KILL);
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn drain(reader: &mut impl Read, output: &mut Vec<u8>) -> Result<()> {
    let mut buf = [0; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) if output.len() + n <= MAX_OUTPUT => output.extend_from_slice(&buf[..n]),
            Ok(_) => return Err(Error::Command("replay stdout exceeds 64 KiB".into())),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub(crate) fn run(
    args: &[String],
    cwd: &Path,
    seed: u64,
    trace: Option<&Path>,
) -> Result<(i32, Vec<u8>)> {
    run_with_limit(args, cwd, seed, trace, LIMIT)
}

fn run_with_limit(
    args: &[String],
    cwd: &Path,
    seed: u64,
    trace: Option<&Path>,
    limit: Duration,
) -> Result<(i32, Vec<u8>)> {
    execute(args, cwd, seed, trace, limit, None)
}

pub(crate) fn run_proxy(args: &[String], seed: u64, proxy: std::net::SocketAddr) -> Result<i32> {
    Ok(execute(args, &env::current_dir()?, seed, None, LIMIT, Some(proxy))?.0)
}

fn execute(
    args: &[String],
    cwd: &Path,
    seed: u64,
    trace: Option<&Path>,
    limit: Duration,
    proxy: Option<std::net::SocketAddr>,
) -> Result<(i32, Vec<u8>)> {
    let mut cmd = Command::new(program(args, cwd)?);
    cmd.args(&args[1..])
        .current_dir(cwd)
        .process_group(0)
        .env("LC_ALL", "C")
        .env("PWD", cwd)
        .env("SIMBOX_WORLD", cwd)
        .env("SIMBOX_SEED", seed.to_string())
        .env_remove("SIMBOX_TRACE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(addr) = proxy {
        cmd.env("SIMBOX_PROXY", addr.to_string());
    }
    if let Some(input) = trace {
        cmd.env("SIMBOX_TRACE", input)
            .stdin(File::open(input)?)
            .stdout(Stdio::piped());
    }
    check_cancelled()?;
    let start = Instant::now();
    let mut group = Group(
        cmd.spawn()
            .map_err(|e| Error::Command(format!("{}: {e}", args[0])))?,
    );
    if let Some(out) = &group.0.stdout {
        fcntl_setfl(out, OFlags::NONBLOCK).map_err(io::Error::from)?;
    }
    let mut output = Vec::new();
    loop {
        // Early return drops Group, killing the entire group and reaping the child.
        check_cancelled()?;
        let status = group.0.try_wait()?;
        if let Some(out) = &mut group.0.stdout {
            drain(out, &mut output)?;
        }
        if let Some(status) = status {
            return Ok((
                status
                    .code()
                    .ok_or_else(|| Error::Command(format!("{}: {status}", args[0])))?,
                output,
            ));
        }
        if start.elapsed() >= limit {
            return Err(Error::Command(format!("{} exceeded {limit:?}", args[0])));
        }
        thread::sleep(Duration::from_millis(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timeout_reaps_the_process_group() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let argv = [
            "/bin/sh",
            "-c",
            "trap '' TERM; (/bin/sleep 0.5; : > escaped) & : > started; wait",
        ]
        .map(str::to_owned);
        let r = run_with_limit(&argv, tmp.path(), 0, None, Duration::from_millis(200));
        assert!(matches!(r,Err(Error::Command(message)) if message.contains("exceeded")));
        assert!(tmp.path().join("started").is_file());
        thread::sleep(Duration::from_millis(550));
        assert!(!tmp.path().join("escaped").exists());
        Ok(())
    }

    #[test]
    fn output_limit_and_missing_executable_are_errors() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let input = tmp.path().join("input");
        std::fs::write(&input, vec![1; MAX_OUTPUT + 1])?;
        let r = run(&["/bin/cat".into()], tmp.path(), 0, Some(&input));
        assert!(matches!(r,Err(Error::Command(message)) if message.contains("64 KiB")));
        assert!(run(&["no-such-test-application".into()], tmp.path(), 0, None).is_err());
        Ok(())
    }
}

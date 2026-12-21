//! Complement-based delta debugging with strict signature and retry matching.
use crate::{Error, Result, invalid, runner, world::scratch};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fs,
    time::{Duration, Instant},
};

#[derive(Debug, Serialize)]
pub struct Reduction {
    pub failure_id: String,
    pub trace: Vec<Value>,
    pub original_steps: usize,
    pub probes: usize,
    pub retries: u32,
    pub passes: usize,
    pub failures: usize,
    pub other_failures: usize,
    pub pass_rate: f64,
    pub fail_rate: f64,
}

pub fn ddmin(
    mut trace: Vec<Value>,
    retries: u32,
    mut replay: impl FnMut(&[Value]) -> Result<Option<String>>,
) -> Result<Reduction> {
    if trace.len() > 1024 || !(1..=10).contains(&retries) {
        return Err(invalid(
            "expected 0..1024 trace steps and 1..10 trials per probe",
        ));
    }
    let original_steps = trace.len();
    let start = Instant::now();
    let mut probes = 0;
    let (mut passes, mut failures, mut other_failures) = (0, 0, 0);
    let mut probe = |steps: &[Value], target: Option<&str>| -> Result<Option<String>> {
        if probes >= 10_000 || start.elapsed() > Duration::from_secs(300) {
            return Err(invalid("shrink budget exceeded"));
        }
        probes += 1;
        let mut id = target.map(str::to_owned);
        let mut stable = true;
        for _ in 0..retries {
            if start.elapsed() > Duration::from_secs(300) {
                return Err(invalid("shrink time limit exceeded"));
            }
            match replay(steps)? {
                None => {
                    passes += 1;
                    stable = false;
                }
                Some(s) if s.trim().is_empty() => return Err(invalid("empty failure_id")),
                Some(s) if id.as_ref().is_some_and(|expected| expected != &s) => {
                    other_failures += 1;
                    stable = false;
                }
                Some(s) => {
                    failures += 1;
                    id = Some(s);
                }
            }
        }
        Ok(if stable { id } else { None })
    };
    let failure_id = probe(&trace, None)?
        .ok_or_else(|| invalid("initial trace needs a stable failure_id across all trials"))?;
    let mut n = 2;
    'reduce: while !trace.is_empty() {
        let width = trace.len().div_ceil(n);
        for start in (0..trace.len()).step_by(width) {
            let end = (start + width).min(trace.len());
            let candidate = trace[..start]
                .iter()
                .chain(&trace[end..])
                .cloned()
                .collect::<Vec<_>>();
            if probe(&candidate, Some(&failure_id))?.is_some() {
                trace = candidate;
                n = n.saturating_sub(1).max(2);
                continue 'reduce;
            }
        }
        if width == 1 {
            break;
        }
        n = (n * 2).min(trace.len());
    }
    if probe(&trace, Some(&failure_id))?.is_none() {
        return Err(invalid("final replay no longer reproduces the failure"));
    }
    let attempts = (passes + failures + other_failures) as f64;
    Ok(Reduction {
        failure_id,
        original_steps,
        trace,
        probes,
        retries,
        passes,
        failures,
        other_failures,
        pass_rate: passes as f64 / attempts,
        fail_rate: (failures + other_failures) as f64 / attempts,
    })
}

#[derive(Deserialize)]
struct Failure {
    failure_id: String,
}

pub fn shrink(trace: Vec<Value>, argv: &[String], retries: u32) -> Result<Reduction> {
    ddmin(trace, retries, |steps| {
        let temp = scratch()?;
        let path = temp.path().join("trace.json");
        fs::write(&path, serde_json::to_vec(steps)?)?;
        let (status, output) = runner::run(argv, temp.path(), 0, Some(&path))?;
        match status {
            0 => Ok(None),
            1 => Ok(Some(
                serde_json::from_slice::<Failure>(&output)
                    .map_err(|_| invalid("exit 1 requires JSON stdout with failure_id"))?
                    .failure_id,
            )),
            _ => Err(Error::Command(format!("replay exited {status}"))),
        }
    })
}

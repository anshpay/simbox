//! Differential execution from one immutable starting snapshot.
use crate::{
    Error, Result,
    diff::{self, Difference},
    oracle::{self, VerificationReceipt},
    runner,
    spec::PinnedSpec,
    world::{World, check_pin, scratch},
};
use serde::Serialize;
use serde_json::json;
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct Equivalence {
    pub equivalent: bool,
    pub failure_id: Option<String>,
    pub first_difference: Option<Difference>,
    pub checkpoint_sha256: String,
    pub baseline_sha256: String,
    pub candidate_sha256: String,
    pub seed: u64,
    pub receipt: Option<VerificationReceipt>,
}

pub fn equiv(
    from: &Path,
    old: &[String],
    new: &[String],
    spec: Option<&PinnedSpec>,
    seed: u64,
) -> Result<Equivalence> {
    let initial = World::open(from)?;
    let checkpoint_sha256 = initial.digest()?;
    let tmp = scratch()?;
    let (left, right) = (tmp.path().join("old"), tmp.path().join("new"));
    for dest in [&left, &right] {
        initial.copy_to(dest)?;
        check_pin("copy", &checkpoint_sha256, &World::open(dest)?.digest()?)?;
    }
    let identity = |args: &[String], cwd: &Path, flag: &str| {
        runner::identity(args, cwd).map_err(|err| {
            let missing = matches!(&err, Error::Command(_))
                || matches!(&err, Error::Io(e) if e.kind() == std::io::ErrorKind::NotFound);
            if let [name] = args
                && missing
                && name.contains(char::is_whitespace)
            {
                return Error::Command(format!(
                    "executable {name:?} not found. Pass arguments separately, e.g. {flag} python3 x.py add"
                ));
            }
            err
        })
    };
    let baseline_sha256 = identity(old, &left, "--old")?;
    let candidate_sha256 = identity(new, &right, "--new")?;
    let (status, _) = runner::run(old, &left, seed, None)?;
    if status != 0 {
        return Err(Error::Command(format!("baseline exited {status}")));
    }
    let baseline_output = World::open(&left)?.digest()?;
    check_pin(
        "candidate input",
        &checkpoint_sha256,
        &World::open(&right)?.digest()?,
    )?;
    check_pin(
        "candidate",
        &candidate_sha256,
        &runner::identity(new, &right)?,
    )?;
    let (status, _) = runner::run(new, &right, seed, None)?;
    check_pin(
        "checkpoint",
        &checkpoint_sha256,
        &World::open(from)?.digest()?,
    )?;
    let (a, b) = (World::open(&left)?, World::open(&right)?);
    check_pin("baseline output", &baseline_output, &a.digest()?)?;
    let receipt = if status == 0 {
        spec.map(|s| {
            oracle::evaluate(
                s,
                &b,
                Some(&initial),
                Some((candidate_sha256.clone(), seed)),
            )
        })
        .transpose()?
    } else {
        None
    };
    let first_difference = if status != 0 {
        Some(Difference::new("command_exit", "new").values(json!(0), json!(status)))
    } else {
        diff::first(&a, &b)?
    };
    let failure_id = match &first_difference {
        Some(difference) => Some(difference.failure_id()?),
        None => receipt.as_ref().and_then(|r| r.failure_id.clone()),
    };
    let first_difference = first_difference.or_else(|| receipt.as_ref()?.first_difference.clone());
    Ok(Equivalence {
        equivalent: first_difference.is_none(),
        failure_id,
        first_difference,
        checkpoint_sha256,
        baseline_sha256,
        candidate_sha256,
        seed,
        receipt,
    })
}

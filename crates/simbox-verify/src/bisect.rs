//! Ordered snapshot history. No executable instructions are accepted from a history file.
use crate::{
    Result, invalid,
    oracle::verify,
    read_json,
    spec::PinnedSpec,
    world::{check_pin, world_sha256},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    checkpoint: PathBuf,
    checkpoint_sha256: String,
    spec_sha256: String,
    revisions: Vec<Revision>,
}

#[derive(Deserialize, Serialize, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Revision {
    pub revision: String,
    pub artifact_sha256: String,
    pub world: Option<PathBuf>,
}

#[derive(Serialize, Debug, PartialEq)]
pub enum Verdict {
    Exact,
    Range,
    Inconclusive,
}

#[derive(Serialize, Debug)]
pub struct Boundary {
    pub verdict: Verdict,
    pub last_good: Option<Revision>,
    pub first_bad: Option<Revision>,
    pub probes: usize,
    pub checkpoint_sha256: String,
    pub spec_sha256: String,
}

fn valid_hash(pin: &str) -> bool {
    pin.len() == 64
        && pin
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Search a monotone good-to-bad history. A missing build is unknown, never a pass.
pub fn search(
    revisions: &[Revision],
    checkpoint: &str,
    spec: &str,
    mut probe: impl FnMut(&Revision) -> Result<Option<bool>>,
) -> Result<Boundary> {
    let mut names = BTreeSet::new();
    if !valid_hash(checkpoint)
        || !valid_hash(spec)
        || !(2..=10_000).contains(&revisions.len())
        || revisions.iter().any(|r| {
            r.revision.trim().is_empty()
                || !names.insert(&r.revision)
                || !valid_hash(&r.artifact_sha256)
        })
    {
        return Err(invalid(
            "expected 2..10000 unique revisions and lowercase SHA-256 pins",
        ));
    }
    let mut result = Boundary {
        verdict: Verdict::Inconclusive,
        last_good: None,
        first_bad: None,
        probes: 0,
        checkpoint_sha256: checkpoint.into(),
        spec_sha256: spec.into(),
    };
    let (mut good, mut bad) = (0, revisions.len() - 1);
    let mut test = |index: usize| {
        crate::runner::check_cancelled()?;
        result.probes += 1;
        probe(&revisions[index])
    };
    if test(good)? != Some(true) || test(bad)? != Some(false) {
        return Ok(result);
    }
    // Pick the nearest available midpoint without reproving gaps.
    let mut candidates = (1..bad).collect::<BTreeSet<_>>();
    while good + 1 < bad {
        let mid = good + (bad - good) / 2;
        let next = candidates
            .range(mid..bad)
            .next()
            .or_else(|| candidates.range(good + 1..mid).next_back())
            .copied();
        let Some(index) = next else { break };
        candidates.remove(&index);
        match test(index)? {
            Some(true) => good = index,
            Some(false) => bad = index,
            None => {}
        }
    }
    if test(good)? == Some(true) && test(bad)? == Some(false) {
        result.last_good = Some(revisions[good].clone());
        result.first_bad = Some(revisions[bad].clone());
        result.verdict = if good + 1 == bad {
            Verdict::Exact
        } else {
            Verdict::Range
        };
    }
    Ok(result)
}

pub fn bisect(history_path: &Path, spec: &PinnedSpec) -> Result<Boundary> {
    let history: History = read_json(history_path)?;
    check_pin("spec", &history.spec_sha256, spec.sha256())?;
    crate::check_path(&history.checkpoint)?;
    for world in history.revisions.iter().filter_map(|r| r.world.as_deref()) {
        crate::runner::check_cancelled()?;
        crate::check_path(world)?;
    }
    let base = history_path.parent().unwrap_or(Path::new("."));
    let before = base.join(&history.checkpoint);
    check_pin(
        "checkpoint",
        &history.checkpoint_sha256,
        &world_sha256(&before)?,
    )?;
    search(
        &history.revisions,
        &history.checkpoint_sha256,
        spec.sha256(),
        |r| {
            let Some(world) = &r.world else {
                return Ok(None);
            };
            let receipt = verify(spec, &base.join(world), Some(&before))?;
            check_pin(
                "checkpoint",
                &history.checkpoint_sha256,
                receipt.checkpoint_sha256.as_deref().unwrap_or_default(),
            )?;
            check_pin(&r.revision, &r.artifact_sha256, &receipt.world_sha256)?;
            Ok(Some(receipt.passed))
        },
    )
}

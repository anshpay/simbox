//! Receipts distinguish static observations from commands exercised under a seed.
use crate::{
    Result, config,
    diff::{Difference, fields},
    http, invalid,
    spec::{Invariant, Op, PinnedSpec},
    sqlite,
    world::{World, check_pin},
};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{cmp::Ordering, path::Path};

#[derive(Debug, Serialize)]
pub struct VerificationReceipt {
    pub spec_sha256: String,
    pub world_sha256: String,
    pub checkpoint_sha256: Option<String>,
    pub candidate_sha256: String,
    pub evidence_tier: &'static str,
    pub failure_id: Option<String>,
    pub first_difference: Option<Difference>,
    pub passed: bool,
    pub seeds_checked: Vec<u64>,
}

// Compare the integral and fractional parts separately. An i64 or u64 always
// fits in i128, even outside the exact integer range of an f64. A larger real
// saturates at an i128 bound, which still orders it beyond either integer.
fn integer_vs_real(integer: i128, real: f64) -> Ordering {
    integer.cmp(&(real as i128)).then_with(|| {
        if real.fract() > 0.0 {
            Ordering::Less
        } else if real.fract() < 0.0 {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    })
}

fn compare(op: Op, expected: &Value, actual: &Value) -> Result<bool> {
    let integer = |v: &Value| {
        v.as_i64()
            .map(i128::from)
            .or_else(|| v.as_u64().map(i128::from))
    };
    let order = match (integer(actual), integer(expected)) {
        (Some(a), Some(b)) => Some(a.cmp(&b)),
        (Some(a), None) => expected.as_f64().map(|b| integer_vs_real(a, b)),
        (None, Some(b)) => actual.as_f64().map(|a| integer_vs_real(b, a).reverse()),
        (None, None) => match (actual.as_f64(), expected.as_f64()) {
            (Some(a), Some(b)) => a.partial_cmp(&b),
            _ => None,
        },
    };
    Ok(match op {
        Op::Eq | Op::Ne => {
            let equal = order.map_or_else(|| actual == expected, Ordering::is_eq);
            equal == matches!(op, Op::Eq)
        }
        op => {
            let cmp =
                order.ok_or_else(|| invalid("relational operators require numeric scalars"))?;
            match op {
                Op::Le => cmp != Ordering::Greater,
                Op::Ge => cmp != Ordering::Less,
                Op::Lt => cmp == Ordering::Less,
                _ => cmp == Ordering::Greater,
            }
        }
    })
}

fn check(inv: &Invariant, world: &World, before: Option<&World>) -> Result<Option<Difference>> {
    let baseline =
        || before.ok_or_else(|| invalid("preservation requires --before or equiv --from"));
    let name = match inv {
        Invariant::SqliteRowCount { path, .. }
        | Invariant::SqliteQueryAssert { path, .. }
        | Invariant::SqliteRowsPreserved { path, .. }
        | Invariant::JsonFieldEquals { path, .. }
        | Invariant::PrefsPreserved { path }
        | Invariant::HttpAtMostOnce { path, .. } => path,
        Invariant::WorldConverged { backend, .. } => backend,
    };
    if !world.entries.contains_key(name) {
        return Ok(Some(Difference::new("missing_file", name)));
    }
    let file = world.file(name)?;
    Ok(match inv {
        Invariant::SqliteRowCount {
            table,
            op,
            expected,
            ..
        } => {
            let actual = sqlite::count(&file, table)?;
            let expected = json!(expected);
            if compare(*op, &expected, &actual)? {
                None
            } else {
                let mut d = Difference::new("sqlite_row_count", name).values(expected, actual);
                d.table = Some(table.clone());
                Some(d)
            }
        }
        Invariant::SqliteQueryAssert {
            query,
            op,
            expected,
            ..
        } => {
            let actual = sqlite::scalar(&file, query)?;
            (!compare(*op, expected, &actual)?).then(|| {
                Difference::new("sqlite_query_assert", name).values(expected.clone(), actual)
            })
        }
        Invariant::SqliteRowsPreserved {
            table, ids_only, ..
        } => sqlite::preserved(name, table, &baseline()?.file(name)?, &file, *ids_only)?,
        Invariant::JsonFieldEquals {
            pointer, expected, ..
        } => {
            let doc = config::load(&file)?;
            let actual = doc.pointer(pointer);
            if actual == Some(expected) {
                None
            } else {
                let mut d = Difference::new("json_field_equals", name);
                d.pointer = Some(pointer.clone());
                d.expected = Some(expected.clone());
                d.actual = actual.cloned();
                Some(d)
            }
        }
        Invariant::PrefsPreserved { .. } => fields(
            name,
            "",
            &config::load(&baseline()?.file(name)?)?,
            &config::load(&file)?,
            true,
        ),
        Invariant::HttpAtMostOnce {
            method, endpoint, ..
        } => http::at_most_once(
            name,
            &file,
            method.as_deref().unwrap_or("POST"),
            endpoint.as_deref(),
        )?,
        Invariant::WorldConverged { participants, .. } => {
            let expected = config::load(&file)?;
            // JSON and TOML already use canonical decimals. Keep the original
            // plist for typed plist comparisons, even in a mixed participant list.
            let decimal_format = |path: &str| path.ends_with(".json") || path.ends_with(".toml");
            let mut decimal_backend = None;
            for p in participants {
                crate::runner::check_cancelled()?;
                if !world.entries.contains_key(p) {
                    return Ok(Some(Difference::new("missing_file", p)));
                }
                let mut actual = config::load(&world.file(p)?)?;
                if decimal_format(name) && p.ends_with(".plist") {
                    crate::json::normalize(&mut actual)?;
                }
                let reference = if name.ends_with(".plist") && decimal_format(p) {
                    match &decimal_backend {
                        Some(value) => value,
                        None => {
                            let mut value = expected.clone();
                            crate::json::normalize(&mut value)?;
                            decimal_backend.insert(value)
                        }
                    }
                } else {
                    &expected
                };
                if let Some(mut d) = fields(p, "", reference, &actual, false) {
                    d.kind = "world_diverged";
                    return Ok(Some(d));
                }
            }
            None
        }
    })
}

pub(crate) fn evaluate(
    spec: &PinnedSpec,
    world: &World,
    before: Option<&World>,
    run: Option<(String, u64)>,
) -> Result<VerificationReceipt> {
    let world_sha256 = world.digest()?;
    let checkpoint_sha256 = before.map(World::digest).transpose()?;
    let mut first_difference = None;
    let mut failure_id = None;
    for (index, inv) in spec.invariants.iter().enumerate() {
        crate::runner::check_cancelled()?;
        first_difference = check(inv, world, before)?;
        if let Some(witness) = &first_difference {
            // Two distinct SQL predicates can have identical scalar witnesses.
            let identity = serde_json::to_vec(&(spec.sha256(), index, witness))?;
            failure_id = Some(hex::encode(Sha256::digest(identity)));
            break;
        }
    }
    check_pin("world", &world_sha256, &World::open(&world.root)?.digest()?)?;
    if let (Some(initial), Some(digest)) = (before, &checkpoint_sha256) {
        check_pin("checkpoint", digest, &World::open(&initial.root)?.digest()?)?;
    }
    let (candidate_sha256, evidence_tier, seeds_checked) = match run {
        Some((digest, seed)) => (digest, "local_command", vec![seed]),
        None => (world_sha256.clone(), "snapshot", Vec::new()),
    };
    Ok(VerificationReceipt {
        spec_sha256: spec.sha256().into(),
        world_sha256,
        checkpoint_sha256,
        candidate_sha256,
        evidence_tier,
        failure_id,
        seeds_checked,
        passed: first_difference.is_none(),
        first_difference,
    })
}

pub fn verify(
    spec: &PinnedSpec,
    world: &Path,
    before: Option<&Path>,
) -> Result<VerificationReceipt> {
    evaluate(
        spec,
        &World::open(world)?,
        before.map(World::open).transpose()?.as_ref(),
        None,
    )
}

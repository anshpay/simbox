//! The expected digest comes from outside the spec. Protect that input in CI.
use crate::{
    Result, invalid,
    world::{check_pin, read},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    io::Write,
    path::{Path, PathBuf},
};
use tempfile::NamedTempFile;
use toml::de::DeValue;

#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub(crate) enum Op {
    #[default]
    #[serde(rename = "==", alias = "=")]
    Eq,
    #[serde(rename = "!=")]
    Ne,
    #[serde(rename = "<=")]
    Le,
    #[serde(rename = ">=")]
    Ge,
    #[serde(rename = "<")]
    Lt,
    #[serde(rename = ">")]
    Gt,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Invariant {
    SqliteRowCount {
        path: String,
        table: String,
        #[serde(default)]
        op: Op,
        expected: u64,
    },
    SqliteQueryAssert {
        path: String,
        query: String,
        #[serde(default)]
        op: Op,
        expected: Value,
    },
    SqliteRowsPreserved {
        path: String,
        table: String,
        #[serde(default)]
        ids_only: bool,
    },
    JsonFieldEquals {
        path: String,
        pointer: String,
        expected: Value,
    },
    PrefsPreserved {
        path: String,
    },
    HttpAtMostOnce {
        path: String,
        method: Option<String>,
        endpoint: Option<String>,
    },
    WorldConverged {
        backend: String,
        participants: Vec<String>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    version: u32,
    invariants: Vec<Invariant>,
}

#[derive(Debug)]
pub struct PinnedSpec {
    sha256: String,
    pub(crate) invariants: Vec<Invariant>,
}

fn sidecar(path: &Path, ext: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(ext);
    PathBuf::from(s)
}

// TOML has no null literal. During deserialization into a JSON value, a
// non-finite TOML float becomes null, including inside arrays and tables.
fn has_null(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Array(a) => a.iter().any(has_null),
        Value::Object(m) => m.values().any(has_null),
        _ => false,
    }
}

impl PinnedSpec {
    pub fn load(path: &Path, pin: Option<&str>) -> Result<Self> {
        let expected = match pin {
            Some(s) => s.to_owned(),
            None => {
                let file = sidecar(path, ".sha256");
                let digest = read(&file).map_err(|e| {
                    invalid(format!(
                        "provide --spec-sha256 or a trusted {} ({e})",
                        file.display()
                    ))
                })?;
                std::str::from_utf8(&digest)
                    .map_err(|_| invalid("invalid digest file"))?
                    .trim()
                    .to_owned()
            }
        };
        let bytes = read(path)?;
        let sha256 = hex::encode(Sha256::digest(&bytes));
        check_pin("spec", &expected, &sha256)?;
        let text = std::str::from_utf8(&bytes).map_err(|_| invalid("invalid spec encoding"))?;
        let parse_error = |e| {
            invalid(format!(
                "invalid simspec: {}",
                crate::config::toml_error(text, &e)
            ))
        };
        let mut document = toml::de::DeTable::parse(text).map_err(parse_error)?;
        // Preserve exact expectations before Serde's tagged enum buffers numbers
        // as machine integers or f64. Keep the field present for schema validation.
        let mut expectations = std::collections::BTreeMap::new();
        if let Some(DeValue::Array(rules)) = document
            .get_mut()
            .get_mut("invariants")
            .map(|v| v.get_mut())
        {
            for (index, rule) in rules.iter_mut().enumerate() {
                let DeValue::Table(fields) = rule.get_mut() else {
                    continue;
                };
                let Some(kind) = fields.get("kind") else {
                    continue;
                };
                let Some(name) = kind.get_ref().as_str() else {
                    continue;
                };
                const KINDS: &[&str] = &[
                    "sqlite_row_count",
                    "sqlite_query_assert",
                    "sqlite_rows_preserved",
                    "json_field_equals",
                    "prefs_preserved",
                    "http_at_most_once",
                    "world_converged",
                ];
                if !KINDS.contains(&name) {
                    let category = format!(
                        "unknown invariant kind. Expected one of: {}",
                        KINDS.join(", ")
                    );
                    let detail = crate::config::toml_error_at(text, Some(kind.span()), &category);
                    return Err(invalid(format!("invalid simspec: {detail}")));
                }
                if name == "json_field_equals"
                    && fields
                        .get("path")
                        .and_then(|v| v.get_ref().as_str())
                        .is_some_and(|path| path.ends_with(".json") || path.ends_with(".toml"))
                    && let Some(raw) = fields.get_mut("expected")
                {
                    expectations.insert(index, crate::config::toml_value(raw.get_ref(), false)?);
                    *raw.get_mut() = DeValue::Boolean(false);
                }
            }
        }
        let mut spec =
            Spec::deserialize(toml::Deserializer::from(document)).map_err(parse_error)?;
        if spec.version != 1 || !(1..=256).contains(&spec.invariants.len()) {
            return Err(invalid("expected version = 1 and 1..256 [[invariants]]"));
        }
        for (index, invariant) in spec.invariants.iter_mut().enumerate() {
            if let Invariant::JsonFieldEquals { expected, .. } = invariant
                && let Some(exact) = expectations.remove(&index)
            {
                *expected = exact;
            }
            match invariant {
                Invariant::SqliteQueryAssert { expected, .. }
                | Invariant::JsonFieldEquals { expected, .. }
                    if has_null(expected) =>
                {
                    return Err(invalid("non-finite numbers in expected value"));
                }
                Invariant::WorldConverged {
                    backend,
                    participants,
                } if !(1..=256).contains(&participants.len()) || participants.contains(backend) => {
                    return Err(invalid(
                        "expected 1..256 participant paths distinct from backend",
                    ));
                }
                Invariant::JsonFieldEquals { pointer, .. }
                    if !pointer.is_empty() && !pointer.starts_with('/') =>
                {
                    return Err(invalid("use JSON Pointer, e.g. /account/id"));
                }
                Invariant::HttpAtMostOnce {
                    method: Some(s), ..
                } if !matches!(s.as_str(), "POST" | "PATCH" | "PUT" | "DELETE") => {
                    return Err(invalid("expected POST, PATCH, PUT or DELETE"));
                }
                _ => {}
            }
        }
        Ok(Self {
            sha256,
            invariants: spec.invariants,
        })
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

#[derive(Serialize)]
pub struct Starter {
    pub spec: PathBuf,
    pub spec_sha256: String,
    pub world: PathBuf,
}

fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    f.write_all(bytes)?;
    f.as_file().sync_all()?;
    f.persist_noclobber(path).map_err(|e| e.error)?;
    Ok(())
}

pub fn init_spec(path: &Path) -> Result<Starter> {
    let template = br#"version = 1

[[invariants]]
kind = "json_field_equals"
path = "settings.json"
pointer = "/sync/enabled"
expected = true
"#;
    let spec_sha256 = hex::encode(Sha256::digest(template));
    let world = sidecar(path, ".world");
    let pin = sidecar(path, ".sha256");
    for item in [&world, &pin, &path.to_path_buf()] {
        if item.symlink_metadata().is_ok() {
            return Err(invalid(format!("refusing to overwrite {}", item.display())));
        }
    }
    std::fs::create_dir(&world)?;
    publish(
        &world.join("settings.json"),
        br#"{"sync":{"enabled":true}}"#,
    )?;
    publish(&pin, format!("{spec_sha256}\n").as_bytes())?;
    publish(path, template)?;
    Ok(Starter {
        spec: path.into(),
        spec_sha256,
        world,
    })
}

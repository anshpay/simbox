//! Supplemental metadata for objects whose observable behavior depends on
//! more than the normalized tokens in their own CREATE statements.
use super::{MAX_CONSTRAINT_ENTRIES, ddl};
use crate::{Error, Result, diff::Difference, invalid};
use rusqlite::{Connection, Row, limits::Limit, types::ValueRef};
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const MAX_BYTES: usize = 16 * 1024 * 1024;

struct Budget {
    entries: usize,
    bytes: usize,
}

impl Budget {
    fn new() -> Self {
        Self {
            entries: MAX_CONSTRAINT_ENTRIES,
            bytes: MAX_BYTES,
        }
    }

    fn text<'a>(&mut self, row: &'a Row<'_>, column: usize) -> Result<&'a str> {
        self.entries = self
            .entries
            .checked_sub(1)
            .ok_or_else(|| invalid("too many SQLite schema entries"))?;
        let ValueRef::Text(bytes) = row.get_ref(column)? else {
            return Err(invalid("expected SQLite schema text"));
        };
        self.bytes = self
            .bytes
            .checked_sub(bytes.len())
            .ok_or_else(|| invalid("SQLite schema text exceeds 16 MiB"))?;
        std::str::from_utf8(bytes).map_err(|_| invalid("invalid UTF-8 in SQLite schema"))
    }
}

pub(super) fn table_constraints(
    c: &Connection,
    table: &str,
) -> Result<(Vec<String>, Vec<ddl::Timing>)> {
    c.query_row_and_then(
        "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?",
        [table],
        |row| ddl::constraints(Budget::new().text(row, 0)?),
    )
}

#[derive(PartialEq, Serialize)]
#[serde(untagged)]
enum Definition {
    Trigger {
        ddl_sha256: String,
        registration_ordinal: usize,
    },
    View {
        ddl_sha256: String,
        columns_sha256: String,
    },
    UnresolvedView {
        source_sha256: String,
    },
}

fn view_columns(c: &Connection, name: &str, budget: &mut Budget) -> Result<String> {
    // SQLite uses the exact source spelling as the name of an unaliased
    // expression. Ask for metadata only, without executing the SELECT.
    let mut stmt = c.prepare("SELECT name FROM pragma_table_xinfo(?, 'main') ORDER BY cid")?;
    let mut rows = stmt.query([name])?;
    let mut digest = Sha256::new();
    while let Some(row) = rows.next()? {
        let column = budget.text(row, 0)?;
        digest.update((column.len() as u64).to_be_bytes());
        digest.update(column);
    }
    Ok(hex::encode(digest.finalize()))
}

fn objects(c: &Connection) -> Result<BTreeMap<(String, String), Definition>> {
    // Schema loading is complete. Bound nested view expansion separately
    // from the number and aggregate size of the resulting names.
    c.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, 100)?;
    let mut stmt = c.prepare(
        "SELECT type,name,sql,tbl_name FROM main.sqlite_schema
         WHERE type IN ('trigger','view') ORDER BY rowid",
    )?;
    let mut rows = stmt.query([])?;
    let mut objects = BTreeMap::new();
    let mut ordinals = BTreeMap::new();
    let mut definitions = Budget::new();
    let mut columns = Budget::new();
    while let Some(row) = rows.next()? {
        let sql = definitions.text(row, 2)?;
        let kind: String = row.get(0)?;
        let name: String = row.get(1)?;
        let ddl_sha256 = ddl::fingerprint(sql)?;
        let definition = if kind == "trigger" {
            // Bundled SQLite registers triggers in schema rowid order. Only
            // triggers sharing a target, timing and event compete for order.
            let table = row.get::<_, String>(3)?.to_ascii_lowercase();
            let ordinal = ordinals
                .entry((table, ddl::trigger_group(sql)?))
                .or_insert(0);
            let registration_ordinal = *ordinal;
            *ordinal += 1;
            Definition::Trigger {
                ddl_sha256,
                registration_ordinal,
            }
        } else {
            match view_columns(c, &name, &mut columns) {
                Ok(columns_sha256) => Definition::View {
                    ddl_sha256,
                    columns_sha256,
                },
                // Missing dependencies and circular views have no usable
                // column metadata. Preserve their complete source spelling.
                Err(Error::Sqlite(rusqlite::Error::SqliteFailure(e, _)))
                    if e.extended_code.get() == rusqlite::ffi::SQLITE_ERROR =>
                {
                    Definition::UnresolvedView {
                        source_sha256: hex::encode(Sha256::digest(sql.as_bytes())),
                    }
                }
                Err(e) => return Err(e),
            }
        };
        objects.insert((kind, name), definition);
    }
    Ok(objects)
}

pub(super) fn compare(path: &str, a: &Connection, b: &Connection) -> Result<Option<Difference>> {
    let (left, right) = (objects(a)?, objects(b)?);
    for key in left.keys().chain(right.keys()) {
        let (before, after) = (left.get(key), right.get(key));
        if before != after {
            let mut d = Difference::new(
                if key.0 == "trigger" {
                    "trigger_changed"
                } else {
                    "view_changed"
                },
                path,
            );
            d.key = Some(json!({"name":key.1}));
            d.expected = before.map(serde_json::to_value).transpose()?;
            d.actual = after.map(serde_json::to_value).transpose()?;
            return Ok(Some(d));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_budget_accepts_exactly_sixteen_mib() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let mut stmt = db.prepare("SELECT CAST(zeroblob(2048) AS TEXT), CAST(x'FF' AS TEXT)")?;
        let mut rows = stmt.query([])?;
        let row = rows.next()?.ok_or_else(|| invalid("missing test row"))?;
        let mut budget = Budget::new();
        for _ in 0..8192 {
            assert_eq!(budget.text(row, 0)?.len(), 2048);
        }
        assert_eq!(budget.bytes, 0);
        // The excess byte must fail before UTF-8 decoding.
        assert!(
            budget
                .text(row, 1)
                .is_err_and(|e| e.to_string().contains("16 MiB"))
        );
        Ok(())
    }

    #[test]
    fn schema_count_is_checked_before_accessing_the_column() -> Result<()> {
        let db = Connection::open_in_memory()?;
        let mut stmt = db.prepare("SELECT ''")?;
        let mut rows = stmt.query([])?;
        let row = rows.next()?.ok_or_else(|| invalid("missing test row"))?;
        let mut budget = Budget::new();
        for _ in 0..MAX_CONSTRAINT_ENTRIES {
            budget.text(row, 0)?;
        }
        assert!(
            budget
                .text(row, 99)
                .is_err_and(|e| e.to_string().contains("too many"))
        );
        Ok(())
    }
}

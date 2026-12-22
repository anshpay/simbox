//! Supplemental metadata for objects whose observable behavior depends on
//! more than the normalized tokens in their own CREATE statements.
use super::{MAX_CONSTRAINT_ENTRIES, ddl};
use crate::{Error, Result, diff::Difference, invalid};
use rusqlite::{Connection, Row, types::ValueRef};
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
        self.charge(bytes.len())?;
        std::str::from_utf8(bytes).map_err(|_| invalid("invalid UTF-8 in SQLite schema"))
    }

    fn charge(&mut self, bytes: usize) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_sub(bytes)
            .ok_or_else(|| invalid("SQLite schema text exceeds 16 MiB"))?;
        Ok(())
    }
}

pub(super) fn table_constraints(c: &Connection, table: &str) -> Result<ddl::Constraints> {
    let mut budget = Budget::new();
    let columns = c
        .prepare("SELECT name,cid FROM pragma_table_xinfo(?)")?
        .query_map([table], |row| {
            Ok((
                super::ident(&row.get::<_, String>(0)?).to_ascii_uppercase(),
                row.get(1)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let mut result = c.query_row_and_then(
        "SELECT sql FROM main.sqlite_schema WHERE type='table' AND name=?",
        [table],
        |row| ddl::constraints(budget.text(row, 0)?, &columns),
    )?;
    let mut stmt = c.prepare(
        "SELECT name,sql FROM main.sqlite_schema WHERE type='index' AND name IN (
           SELECT i.name FROM pragma_index_list(?) i WHERE i.origin='c' AND
             (i.partial OR EXISTS (SELECT 1 FROM pragma_index_xinfo(i.name) WHERE cid=-2))
         )",
    )?;
    let mut rows = stmt.query([table])?;
    let mut indexes = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let hash = ddl::index(budget.text(row, 1)?, &columns)?;
        indexes.insert(row.get::<_, String>(0)?, hash);
    }
    for (name, hash) in indexes {
        result.extra.push(json!({"index":name, "ddl_sha256":hash}));
    }
    Ok(result)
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

// sqlite3ColumnsFromExprList tries :1 through :4 in a case-insensitive
// namespace before using a random u32. Only discard the suffix after all
// four collisions. The DDL digest still records explicit aliases verbatim.
fn stable_column<'a>(
    column: &'a str,
    suffixes: &mut BTreeMap<String, u8>,
    budget: &mut Budget,
) -> Result<&'a str> {
    let Some((base, suffix)) = column.rsplit_once(':') else {
        return Ok(column);
    };
    if suffix.len() > 10 || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(column);
    }
    let Ok(number) = suffix.parse::<u32>() else {
        return Ok(column);
    };
    let seen = suffixes.entry(base.to_ascii_lowercase()).or_default();
    if *seen == 0b1111 {
        // Charge the maximum decimal width even for a short random number,
        // so the aggregate budget is deterministic too.
        budget.charge(10 - suffix.len())?;
        return Ok(base);
    }
    if suffix.len() == 1 && (1..=4).contains(&number) {
        *seen |= 1 << (number - 1);
    }
    Ok(column)
}

fn view_columns(c: &Connection, name: &str, budget: &mut Budget) -> Result<String> {
    // SQLite uses the exact source spelling as the name of an unaliased
    // expression. Ask for metadata only, without executing the SELECT.
    let mut stmt = c.prepare("SELECT name FROM pragma_table_xinfo(?, 'main') ORDER BY cid")?;
    let mut rows = stmt.query([name])?;
    let mut digest = Sha256::new();
    let mut suffixes = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let column = stable_column(budget.text(row, 0)?, &mut suffixes, budget)?;
        digest.update((column.len() as u64).to_be_bytes());
        digest.update(column);
    }
    Ok(hex::encode(digest.finalize()))
}

fn objects(c: &Connection) -> Result<BTreeMap<(String, String), Definition>> {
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

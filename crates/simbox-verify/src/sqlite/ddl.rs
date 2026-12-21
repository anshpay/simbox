//! Schema details absent from the SQLite pragmas. Only tokenize stored SQL,
//! never execute a trigger, expand a view or evaluate a CHECK to compare it.
use super::{MAX_CONSTRAINT_ENTRIES, ident};
use crate::{Result, diff::Difference, invalid};
use rusqlite::Connection;
use serde::Serialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use sqlite3_parser::lexer::{
    Scanner,
    sql::{TokenType, TokenType::*, Tokenizer},
};
use std::collections::BTreeMap;

struct Tokens<'a> {
    sql: &'a str,
    scanner: Scanner<Tokenizer>,
}

impl<'a> Tokens<'a> {
    fn new(sql: &'a str) -> Self {
        Self {
            sql,
            scanner: Scanner::new(Tokenizer::new()),
        }
    }

    fn next(&mut self) -> Result<Option<(TokenType, &'a str)>> {
        let (start, token, end) = self
            .scanner
            .scan(self.sql.as_bytes())
            .map_err(|e| invalid(format!("invalid SQLite DDL: {e}")))?;
        // Use the original span: the lexer strips the prefix and quotes of blobs.
        Ok(token.map(|(_, kind)| (kind, &self.sql[start..end])))
    }

    // Fingerprint length-delimited tokens so formatting and comments disappear
    // without merging tokens or exposing SQL literals in a receipt.
    fn fingerprint(&mut self, check: bool) -> Result<String> {
        let mut digest = Sha256::new();
        let mut depth = 0usize;
        while let Some((kind, text)) = self.next()? {
            if check {
                match kind {
                    TK_LP => depth += 1,
                    TK_RP if depth == 1 => return Ok(hex::encode(digest.finalize())),
                    TK_RP if depth > 1 => depth -= 1,
                    _ if depth == 0 => return Err(invalid("expected SQLite CHECK expression")),
                    _ => {}
                }
            }
            let canonical = match kind {
                TK_STRING => text.to_owned(),
                // SQLite also accepts these unquoted identifiers as constants.
                TK_ID
                    if text.eq_ignore_ascii_case("true") || text.eq_ignore_ascii_case("false") =>
                {
                    text.to_ascii_uppercase()
                }
                TK_ID => match text.as_bytes()[0] {
                    b'"' => text.to_owned(),
                    b'[' => ident(&text[1..text.len() - 1]),
                    b'`' => ident(&text[1..text.len() - 1].replace("``", "`")),
                    _ => ident(text),
                },
                _ => text.to_ascii_uppercase(),
            };
            digest.update((canonical.len() as u64).to_be_bytes());
            digest.update(canonical);
        }
        if check {
            return Err(invalid("unterminated SQLite CHECK expression"));
        }
        Ok(hex::encode(digest.finalize()))
    }
}

#[derive(Default, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Timing {
    deferrable: bool,
    initially_deferred: bool,
}

pub(super) fn constraints(sql: &str) -> Result<(Vec<String>, Vec<Timing>)> {
    let mut tokens = Tokens::new(sql);
    let mut checks = Vec::new();
    let mut timing = Vec::new();
    let mut depth = 0usize;
    let mut previous = (TK_EOF, TK_EOF);
    while let Some((kind, _)) = tokens.next()? {
        match kind {
            // Module arguments are not column declarations.
            TK_VIRTUAL if previous.1 == TK_CREATE => break,
            TK_LP => depth += 1,
            TK_RP => {
                depth = depth
                    .checked_sub(1)
                    .ok_or_else(|| invalid("unbalanced SQLite DDL"))?
            }
            _ if depth != 1 => {}
            TK_CHECK => checks.push(tokens.fingerprint(true)?),
            TK_REFERENCES => timing.push(Timing::default()),
            // SQLite applies a defer clause to the most recent REFERENCES.
            // INITIALLY and DEFERRED alone can also be a column name and type.
            TK_DEFERRABLE => {
                if let Some(fk) = timing.last_mut() {
                    fk.deferrable = previous.1 != TK_NOT;
                    fk.initially_deferred = false;
                }
            }
            TK_DEFERRED if previous == (TK_DEFERRABLE, TK_INITIALLY) => {
                if let Some(fk) = timing.last_mut() {
                    fk.initially_deferred = true;
                }
            }
            _ => {}
        }
        if checks.len() + timing.len() > MAX_CONSTRAINT_ENTRIES {
            return Err(invalid("too many index or constraint entries"));
        }
        previous = (previous.1, kind);
    }
    checks.sort_unstable();
    Ok((checks, timing))
}

fn objects(c: &Connection) -> Result<BTreeMap<(String, String), String>> {
    let mut stmt =
        c.prepare("SELECT type,name,sql FROM main.sqlite_schema WHERE type IN ('trigger','view')")?;
    let mut rows = stmt.query([])?;
    let mut objects = BTreeMap::new();
    let mut remaining = 16 * 1024 * 1024usize;
    while let Some(row) = rows.next()? {
        let sql: String = row.get(2)?;
        remaining = remaining
            .checked_sub(sql.len())
            .ok_or_else(|| invalid("SQLite trigger/view DDL exceeds 16 MiB"))?;
        if objects.len() >= MAX_CONSTRAINT_ENTRIES {
            return Err(invalid("too many SQLite triggers or views"));
        }
        let key = (row.get(0)?, row.get(1)?);
        objects.insert(key, Tokens::new(&sql).fingerprint(false)?);
    }
    Ok(objects)
}

pub(super) fn compare_objects(
    path: &str,
    a: &Connection,
    b: &Connection,
) -> Result<Option<Difference>> {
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
            d.expected = before.map(|hash| json!({"ddl_sha256":hash}));
            d.actual = after.map(|hash| json!({"ddl_sha256":hash}));
            return Ok(Some(d));
        }
    }
    Ok(None)
}

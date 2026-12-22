//! Extract the parts of stored SQL missing from SQLite metadata. Tokenization
//! preserves literal contents and never runs a trigger or evaluates a CHECK.
use super::{MAX_CONSTRAINT_ENTRIES, ident};
use crate::{Result, invalid};
use serde::Serialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlite3_parser::lexer::{
    Scanner,
    sql::{TokenType, TokenType::*, Tokenizer},
};
use std::collections::BTreeMap;

pub(super) type Columns = BTreeMap<String, i64>;

enum Fragment {
    Statement,
    Parenthesized,
    Key,
    Index,
}

struct Tokens<'a> {
    sql: &'a str,
    scanner: Scanner<Tokenizer>,
    columns: &'a Columns,
}

impl<'a> Tokens<'a> {
    fn new(sql: &'a str) -> Self {
        static EMPTY: Columns = Columns::new();
        Self {
            sql,
            columns: &EMPTY,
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

    fn next_kind(&mut self) -> Result<TokenType> {
        Ok(self.next()?.map_or(TK_EOF, |(kind, _)| kind))
    }

    fn peek(&mut self) -> Result<TokenType> {
        self.scanner.mark();
        let kind = self.next_kind()?;
        self.scanner.reset_to_mark();
        Ok(kind)
    }

    // A fallback keyword like MATCH can start either a CTE name or an
    // operator after a column named "with". Look through the optional flat
    // column list to AS, without descending into expressions or the CTE body.
    fn starts_cte(&mut self) -> Result<bool> {
        self.scanner.mark();
        if self.next_kind()? == TK_RECURSIVE {
            self.next_kind()?;
        }
        let mut token = self.next_kind()?;
        if token == TK_LP {
            loop {
                match self.next_kind()? {
                    TK_RP => {
                        token = self.next_kind()?;
                        break;
                    }
                    TK_LP | TK_EOF => break,
                    _ => {}
                }
            }
        }
        self.scanner.reset_to_mark();
        Ok(token == TK_AS)
    }

    fn role(
        &mut self,
        previous: (TokenType, TokenType),
        kind: TokenType,
        frame_between: bool,
    ) -> Result<TokenType> {
        Ok(match kind {
            TK_CAST | TK_RAISE if self.peek()? == TK_LP => kind,
            TK_CAST | TK_RAISE => TK_ID,
            // Outside a frame, PRECEDING and FOLLOWING can be implicit aliases.
            TK_UNBOUNDED
                if (matches!(previous.1, TK_ROWS | TK_RANGE | TK_GROUPS)
                    || (frame_between && matches!(previous.1, TK_BETWEEN | TK_AND)))
                    && matches!(self.peek()?, TK_PRECEDING | TK_FOLLOWING) =>
            {
                kind
            }
            TK_UNBOUNDED => TK_ID,
            // CAST(with MATCH ('x') AS type) has a similar prefix, but CAST
            // always takes an expression directly after its opening parenthesis.
            TK_WITH if previous == (TK_CAST, TK_LP) => TK_ID,
            TK_WITH if matches!(previous.1, TK_LP | TK_AS) && self.starts_cte()? => kind,
            // In "x NOT MATCH y" NOT follows a value. In "NOT match"
            // it begins a new expression and match is the operand.
            TK_MATCH
                if previous.1 == TK_NOT
                    && matches!(
                        previous.0,
                        TK_ID
                            | TK_RP
                            | TK_INTEGER
                            | TK_FLOAT
                            | TK_STRING
                            | TK_BLOB
                            | TK_NULL
                            | TK_CTIME_KW
                            | TK_END
                    ) =>
            {
                kind
            }
            _ if fallback_identifier(previous, kind) => TK_ID,
            _ => kind,
        })
    }

    fn key(&mut self, column: usize) -> Result<String> {
        if self.peek()? != TK_LP {
            return Ok(column.to_string());
        }
        self.scanner.mark();
        self.next_kind()?;
        let (_, name) = self
            .next()?
            .ok_or_else(|| invalid("missing SQLite key column"))?;
        let mut end = self.next_kind()?;
        if matches!(end, TK_ASC | TK_DESC) {
            end = self.next_kind()?;
        }
        if end == TK_RP {
            let name = identifier(name).to_ascii_uppercase();
            if let Some(ordinal) = self.columns.get(&name) {
                return Ok(ordinal.to_string());
            }
        }
        self.scanner.reset_to_mark();
        self.fingerprint(Fragment::Key)
    }

    // Fingerprint length-delimited tokens so formatting and comments disappear
    // without merging tokens or exposing SQL literals in a receipt.
    fn fingerprint(&mut self, fragment: Fragment) -> Result<String> {
        let parenthesized = matches!(fragment, Fragment::Parenthesized | Fragment::Key);
        let mut digest = Sha256::new();
        let mut depth = 0usize;
        let mut previous = (TK_EOF, TK_EOF);
        // A bound expression can contain a subquery with its own frame.
        let mut frame_depths = Vec::new();
        while let Some((kind, text)) = self.next()? {
            match kind {
                TK_LP => depth += 1,
                TK_RP if parenthesized && depth == 1 => return Ok(hex::encode(digest.finalize())),
                TK_RP if depth > 0 => {
                    if frame_depths.last() == Some(&depth) {
                        frame_depths.pop();
                    }
                    depth -= 1;
                }
                _ if parenthesized && depth == 0 => {
                    return Err(invalid("expected SQLite parenthesized expression"));
                }
                TK_BETWEEN if matches!(previous.1, TK_ROWS | TK_RANGE | TK_GROUPS) => {
                    frame_depths.push(depth);
                }
                _ => {}
            }
            let kind = self.role(previous, kind, frame_depths.last() == Some(&depth))?;
            if matches!(fragment, Fragment::Index | Fragment::Key)
                && depth == 1
                && kind == TK_ASC
                && previous.1 != TK_COLLATE
                && matches!(self.peek()?, TK_COMMA | TK_RP)
            {
                continue;
            }
            previous = (previous.1, kind);
            let mut canonical = match kind {
                TK_STRING => text.to_owned(),
                // SQLite also accepts these unquoted identifiers as constants.
                TK_ID
                    if text.eq_ignore_ascii_case("true") || text.eq_ignore_ascii_case("false") =>
                {
                    text.to_ascii_uppercase()
                }
                TK_ID => identifier(text),
                _ => text.to_ascii_uppercase(),
            };
            // Double-quoted operands can be string literals when no column resolves.
            if kind == TK_ID
                && !matches!(fragment, Fragment::Statement)
                && (!text.starts_with('"')
                    || self.columns.contains_key(&canonical.to_ascii_uppercase()))
            {
                canonical.make_ascii_uppercase();
            }
            digest.update((canonical.len() as u64).to_be_bytes());
            digest.update(canonical);
        }
        if parenthesized {
            return Err(invalid("unterminated SQLite parenthesized expression"));
        }
        Ok(hex::encode(digest.finalize()))
    }
}

fn identifier(text: &str) -> String {
    match text.as_bytes()[0] {
        b'"' => text.to_owned(),
        b'[' => ident(&text[1..text.len() - 1]),
        b'`' => ident(&text[1..text.len() - 1].replace("``", "`")),
        b'\'' => ident(&text[1..text.len() - 1].replace("''", "'")),
        _ => ident(text),
    }
}

// SQLite's %fallback ID applies when the grammar expects a name instead
// of the token's keyword meaning. Only expressions, index terms, views and triggers
// reach this path. Keep operators (in particular LIKE_KW) and constants
// distinct from quoted names, and leave CASE/trigger terminators as END.
fn fallback_identifier(previous: (TokenType, TokenType), kind: TokenType) -> bool {
    match previous {
        (TK_RAISE, TK_LP) | (TK_INSERT | TK_UPDATE, TK_OR) => return false,
        (_, TK_UPDATE | TK_INSTEAD) if kind == TK_OF => return false,
        (_, TK_ON) if kind == TK_CONFLICT => return false,
        (TK_OVER | TK_AS, TK_LP)
            if matches!(kind, TK_PARTITION | TK_ROWS | TK_RANGE | TK_GROUPS) =>
        {
            return false;
        }
        (_, TK_AS | TK_NOT) if kind == TK_MATERIALIZED => return false,
        _ => {}
    }
    match kind {
        TK_LIKE_KW | TK_CTIME_KW => false,
        // These keywords have no syntax role inside the statements we hash.
        TK_ACTION | TK_ANALYZE | TK_ATTACH | TK_CASCADE | TK_COLUMNKW | TK_DATABASE
        | TK_DEFERRED | TK_DETACH | TK_EXCLUSIVE | TK_EXPLAIN | TK_IMMEDIATE | TK_INITIALLY
        | TK_KEY | TK_PLAN | TK_PRAGMA | TK_QUERY | TK_RELEASE | TK_RESTRICT | TK_SAVEPOINT
        | TK_VACUUM | TK_VIRTUAL | TK_WITHOUT | TK_GENERATED | TK_ALWAYS | TK_REINDEX
        | TK_RENAME => true,
        TK_ABORT | TK_AFTER | TK_ASC | TK_BEFORE | TK_BEGIN | TK_BY | TK_CONFLICT | TK_DESC
        | TK_DO | TK_EACH | TK_END | TK_FAIL | TK_FOR | TK_IGNORE | TK_INSTEAD | TK_MATCH
        | TK_NO | TK_OF | TK_OFFSET | TK_RECURSIVE | TK_REPLACE | TK_ROW | TK_ROWS
        | TK_ROLLBACK | TK_TEMP | TK_TRIGGER | TK_VIEW | TK_WITH | TK_NULLS | TK_FIRST
        | TK_LAST | TK_CURRENT | TK_FOLLOWING | TK_PARTITION | TK_PRECEDING | TK_RANGE
        | TK_UNBOUNDED | TK_EXCLUDE | TK_GROUPS | TK_OTHERS | TK_TIES | TK_MATERIALIZED | TK_IF => {
            // A name can follow an object introducer, a qualifier, or an
            // operator that expects its next operand.
            const NAMES: &[TokenType] = &[
                TK_VIEW, TK_TRIGGER, TK_DOT, TK_AS, TK_FROM, TK_JOIN, TK_INTO, TK_UPDATE, TK_ON,
                TK_OF,
            ];
            const EXPRESSIONS: &[TokenType] = &[
                TK_SELECT,
                TK_DISTINCT,
                TK_ALL,
                TK_LP,
                TK_COMMA,
                TK_WHERE,
                TK_BY,
                TK_HAVING,
                TK_SET,
                TK_WHEN,
                TK_THEN,
                TK_ELSE,
                TK_CASE,
            ];
            const OPERATORS: &[TokenType] = &[
                TK_AND, TK_OR, TK_NOT, TK_EQ, TK_NE, TK_GT, TK_GE, TK_LT, TK_LE, TK_IS, TK_BETWEEN,
                TK_PLUS, TK_MINUS, TK_STAR, TK_SLASH, TK_REM, TK_CONCAT, TK_BITAND, TK_BITOR,
                TK_BITNOT, TK_LSHIFT, TK_RSHIFT, TK_LIKE_KW, TK_MATCH, TK_ESCAPE, TK_PTR,
            ];
            NAMES.contains(&previous.1)
                || EXPRESSIONS.contains(&previous.1)
                || OPERATORS.contains(&previous.1)
        }
        _ => false,
    }
}

#[derive(Default, Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Timing {
    deferrable: bool,
    initially_deferred: bool,
}

#[derive(Default)]
pub(super) struct Constraints {
    pub checks: Vec<String>,
    pub timing: Vec<Timing>,
    pub extra: Vec<Value>,
}

pub(super) fn constraints(sql: &str, columns: &Columns) -> Result<Constraints> {
    let mut tokens = Tokens::new(sql);
    tokens.columns = columns;
    let mut result = Constraints::default();
    let Constraints {
        checks,
        timing,
        extra,
    } = &mut result;
    let mut column = 0usize;
    let mut policies = BTreeMap::new();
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
            TK_COMMA => {
                column += 1;
            }
            TK_AS if tokens.peek()? == TK_LP => {
                extra.push(json!({
                    "generated_column": column,
                    "expression_sha256": tokens.fingerprint(Fragment::Parenthesized)?,
                }));
            }
            TK_CHECK => {
                checks.push(tokens.fingerprint(Fragment::Parenthesized)?);
            }
            TK_UNIQUE | TK_PRIMARY | TK_NULL if kind != TK_NULL || previous.1 == TK_NOT => {
                let target = match kind {
                    TK_PRIMARY => {
                        tokens.next_kind()?;
                        "primary_key"
                    }
                    TK_UNIQUE => "unique",
                    _ => "not_null",
                };
                let key = tokens.key(column)?;
                if kind == TK_PRIMARY && matches!(tokens.peek()?, TK_ASC | TK_DESC) {
                    tokens.next_kind()?;
                }
                // SQLite uses the last NOT NULL declaration, including its default policy.
                if kind == TK_NULL {
                    policies.remove(&(target, key.clone()));
                }
                if tokens.peek()? == TK_ON {
                    tokens.next_kind()?;
                    if tokens.next_kind()? != TK_CONFLICT {
                        return Err(invalid("expected SQLite ON CONFLICT"));
                    }
                    let (action, policy) = tokens
                        .next()?
                        .ok_or_else(|| invalid("missing conflict policy"))?;
                    if action != TK_ABORT {
                        policies.insert((target, key), policy.to_ascii_uppercase());
                    }
                }
            }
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
        if checks.len() + timing.len() + extra.len() + policies.len() > MAX_CONSTRAINT_ENTRIES {
            return Err(invalid("too many index or constraint entries"));
        }
        previous = (previous.1, kind);
    }
    for ((target, key), policy) in policies {
        extra.push(json!({"on_conflict":policy, "constraint":target, "key":key}));
    }
    checks.sort_unstable();
    Ok(result)
}

pub(super) fn index(sql: &str, columns: &Columns) -> Result<String> {
    // Skip the header. SQLite already supplies the index and table names.
    let mut tokens = Tokens::new(sql);
    tokens.columns = columns;
    while tokens.peek()? != TK_LP {
        if tokens.next()?.is_none() {
            return Err(invalid("missing SQLite index terms"));
        }
    }
    tokens.fingerprint(Fragment::Index)
}

pub(super) fn fingerprint(sql: &str) -> Result<String> {
    Tokens::new(sql).fingerprint(Fragment::Statement)
}

// sqlite_schema stores CREATE TRIGGER <name> without an IF NOT EXISTS or
// database qualifier. A missing timing clause means BEFORE.
pub(super) fn trigger_group(sql: &str) -> Result<(&'static str, &'static str)> {
    let mut tokens = Tokens::new(sql);
    let mut next = || tokens.next().map(|token| token.map(|(kind, _)| kind));
    if next()? != Some(TK_CREATE) || next()? != Some(TK_TRIGGER) || next()?.is_none() {
        return Err(invalid("invalid SQLite trigger header"));
    }
    let (timing, event) = match next()? {
        Some(TK_AFTER) => ("after", next()?),
        Some(TK_BEFORE) => ("before", next()?),
        Some(TK_INSTEAD) if next()? == Some(TK_OF) => ("instead of", next()?),
        event => ("before", event),
    };
    let event = match event {
        Some(TK_INSERT) => "insert",
        Some(TK_DELETE) => "delete",
        Some(TK_UPDATE) => "update",
        _ => return Err(invalid("invalid SQLite trigger event")),
    };
    Ok((timing, event))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operators_and_constants_keep_their_keyword_role() -> Result<()> {
        assert_eq!(fingerprint("a LIKE b")?, fingerprint("a like b")?);
        assert_eq!(fingerprint("a NOT MATCH b")?, fingerprint("a not match b")?);
        assert_eq!(
            fingerprint("CASE WHEN x THEN 1 END")?,
            fingerprint("case when x then 1 end")?
        );
        assert_eq!(
            fingerprint("CAST(a AS TEXT)")?,
            fingerprint("cast(a as TEXT)")?
        );
        assert_eq!(
            fingerprint("OVER (ROWS BETWEEN CURRENT ROW AND unbounded following)")?,
            fingerprint("OVER (ROWS BETWEEN CURRENT ROW AND UNBOUNDED FOLLOWING)")?
        );
        assert_ne!(
            fingerprint("OVER (ROWS BETWEEN CURRENT ROW AND unbounded following)")?,
            fingerprint("OVER (ROWS BETWEEN CURRENT ROW AND [unbounded] following)")?
        );
        assert_ne!(fingerprint("TRUE")?, fingerprint("[TRUE]")?);
        Ok(())
    }
}

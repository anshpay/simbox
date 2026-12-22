//! A streaming merge join. SQLite sorts the keys; only two rows are held in Rust.
mod ddl;
mod objects;

use crate::{
    Result,
    diff::Difference,
    invalid,
    world::{check_space, copy_file, regular, scratch},
};
use rusqlite::{
    Batch, Connection, OpenFlags, Rows,
    fallible_iterator::FallibleIterator,
    hooks::{AuthAction, AuthContext, Authorization},
    limits::Limit,
    types::ValueRef,
};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    io::Read,
    path::Path,
    time::{Duration, Instant},
};
use tempfile::TempDir;

pub(crate) fn is_db(name: &str) -> bool {
    matches!(
        Path::new(name).extension().and_then(|s| s.to_str()),
        Some("db" | "sqlite" | "sqlite3")
    )
}

fn ident(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

struct Database {
    conn: Connection,
    _snapshot: Option<TempDir>,
}

fn open(path: &Path) -> Result<Database> {
    // Even a read-only handle can create or modify a -shm file. Rebuild WAL
    // indexes privately, never beside the evidence.
    let mut source = regular(path)?;
    let mut header = [0; 20];
    let mut wal = path.as_os_str().to_owned();
    wal.push("-wal");
    let wal = Path::new(&wal);
    let mut snapshot = None;
    let mut db = path.to_owned();
    if (source.read(&mut header)? == 20 && header[18] == 2) || wal.try_exists()? {
        let dir = scratch()?;
        let size = if wal.try_exists()? {
            regular(wal)?.metadata()?.len()
        } else {
            0
        };
        check_space(dir.path(), source.metadata()?.len().saturating_add(size))?;
        db = dir.path().join("main.db");
        copy_file(path, &db)?;
        if size > 0 {
            copy_file(wal, &dir.path().join("main.db-wal"))?;
        }
        snapshot = Some(dir);
    }
    let mut conn = Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    conn.set_limit(Limit::SQLITE_LIMIT_LENGTH, 16 * 1024 * 1024)?;
    conn.set_limit(Limit::SQLITE_LIMIT_SQL_LENGTH, 1024 * 1024)?;
    conn.set_limit(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    conn.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN")?;
    let start = Instant::now();
    conn.progress_handler(
        10000,
        Some(move || {
            simbox_world::cancellation::is_cancelled() || start.elapsed() > Duration::from_secs(30)
        }),
    )?;
    Ok(Database {
        conn,
        _snapshot: snapshot,
    })
}

pub(crate) fn scalar(path: &Path, sql: &str) -> Result<Value> {
    let mut db = open(path)?;
    db.conn
        .authorizer(Some(|ctx: AuthContext<'_>| match ctx.action {
            AuthAction::Select
            | AuthAction::Read { .. }
            | AuthAction::Function { .. }
            | AuthAction::Recursive => Authorization::Allow,
            _ => Authorization::Deny,
        }))?;
    let mut batch = Batch::new(&db.conn, sql);
    let mut stmt = batch.next()?.ok_or_else(|| invalid("empty SQLite query"))?;
    if !stmt.readonly() || stmt.column_count() != 1 || batch.next()?.is_some() {
        return Err(invalid("expected one read-only scalar query"));
    }
    let mut rows = stmt.query([])?;
    let row = rows
        .next()?
        .ok_or_else(|| invalid("expected one scalar row"))?;
    let value = cell(row.get_ref(0)?)?;
    if rows.next()?.is_some() {
        return Err(invalid("expected exactly one scalar row"));
    }
    Ok(value)
}

pub(crate) fn count(path: &Path, table: &str) -> Result<Value> {
    scalar(path, &format!("SELECT count(*) FROM {}", ident(table)))
}

fn cell(v: ValueRef<'_>) -> Result<Value> {
    Ok(match v {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => json!(i),
        ValueRef::Real(f) if f.is_finite() => json!(f),
        ValueRef::Real(f) => json!({"real":f.to_string()}),
        ValueRef::Text(s) => match std::str::from_utf8(s) {
            Ok(s) => json!(s),
            Err(_) => json!({"text_hex":hex::encode(s)}),
        },
        ValueRef::Blob(b) => json!({"blob_hex":hex::encode(b)}),
    })
}

#[derive(Debug, Serialize, PartialEq)]
struct Column {
    ordinal: i32,
    collation: Option<String>,
    name: String,
    datatype: String,
    required: bool,
    default: Option<String>,
    pk: i32,
    hidden: i32,
}

fn columns(c: &Connection, table: &str, mode: Mode) -> Result<Vec<Column>> {
    Ok(c.prepare(
        "SELECT name,type,\"notnull\",dflt_value,pk,hidden,cid FROM pragma_table_xinfo(?) ORDER BY cid",
    )?
    .query_map([table], |r| {
        let name: String = r.get(0)?;
        let collation = if mode == Mode::Exact {
            c.column_metadata(Some("main"), table, name.as_str())?.1
                .map(|s| s.to_str().map(str::to_ascii_uppercase))
                .transpose()?
        } else {
            None
        };
        Ok(Column {
            ordinal: r.get(6)?,
            collation,
            name,
            datatype: r.get::<_, String>(1)?.to_ascii_uppercase(),
            required: r.get(2)?,
            default: r.get(3)?,
            pk: r.get(4)?,
            hidden: r.get(5)?,
        })
    })?
    .collect::<rusqlite::Result<_>>()?)
}

fn keys(table: &str, cols: &[Column]) -> Result<Vec<String>> {
    // SQLite allocates one sequence per AUTOINCREMENT table. The rowid
    // reflects insertion order, but the table name determines the next ID.
    if table == "sqlite_sequence" {
        return Ok(vec!["name".to_owned()]);
    }
    let mut pk = cols.iter().filter(|c| c.pk > 0).collect::<Vec<_>>();
    pk.sort_by_key(|c| c.pk);
    if !pk.is_empty() {
        return Ok(pk.iter().map(|c| c.name.clone()).collect());
    }
    for alias in ["rowid", "_rowid_", "oid"] {
        if !cols.iter().any(|c| c.name.eq_ignore_ascii_case(alias)) {
            return Ok(vec![alias.into()]);
        }
    }
    Err(invalid("all SQLite rowid aliases shadowed"))
}

// Variant order matches ORDER BY typeof(k), k COLLATE BINARY, including
// mixed storage classes on untyped SQLite primary keys.
#[derive(PartialEq, PartialOrd)]
enum Key {
    Blob(Vec<u8>),
    Integer(i64),
    Real(f64),
    Text(Vec<u8>),
}

struct Record {
    sort: Vec<Key>,
    key: Value,
    values: Value,
}

fn next(rows: &mut Rows<'_>, keys: &[String], names: &[String]) -> Result<Option<Record>> {
    let Some(row) = rows.next()? else {
        return Ok(None);
    };
    let mut key = json!({});
    let mut sort = Vec::new();
    for (i, k) in keys.iter().enumerate() {
        let v = row.get_ref(i)?;
        sort.push(match v {
            ValueRef::Blob(b) => Key::Blob(b.to_vec()),
            ValueRef::Integer(n) => Key::Integer(n),
            ValueRef::Real(n) => Key::Real(n),
            ValueRef::Text(b) => Key::Text(b.to_vec()),
            ValueRef::Null => return Err(invalid("ambiguous NULL primary key")),
        });
        key[k] = cell(v)?;
    }
    let mut values = json!({});
    for (i, name) in names.iter().enumerate() {
        values[name] = cell(row.get_ref(i + keys.len())?)?;
    }
    Ok(Some(Record { sort, key, values }))
}

fn select(table: &str, keys: &[String], names: &[String]) -> String {
    let projection = keys
        .iter()
        .chain(names)
        .map(|n| ident(n))
        .collect::<Vec<_>>()
        .join(",");
    let order = keys
        .iter()
        .map(|n| {
            let k = ident(n);
            format!("typeof({k}), {k} COLLATE BINARY")
        })
        .collect::<Vec<_>>()
        .join(",");
    format!("SELECT {projection} FROM {} ORDER BY {order}", ident(table))
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Mode {
    Exact,
    Preserve,
    Ids,
}

fn table_diff(
    path: &str,
    table: &str,
    a: &Connection,
    b: &Connection,
    mode: Mode,
) -> Result<Option<Difference>> {
    let make = |kind| {
        let mut d = Difference::new(kind, path);
        d.table = Some(table.into());
        d
    };
    let (left, right) = (columns(a, table, mode)?, columns(b, table, mode)?);
    if left.is_empty() {
        return Err(invalid(format!("missing baseline table {table}")));
    }
    if right.is_empty() {
        return Ok(Some(make("missing_table")));
    }
    let pk = keys(table, &left)?;
    let other_pk = keys(table, &right)?;
    if pk != other_pk {
        return Ok(Some(
            make("primary_key_changed").values(json!(pk), json!(other_pk)),
        ));
    }
    let mut names = Vec::new();
    if mode != Mode::Ids {
        for col in &left {
            let other = right.iter().find(|c| c.name == col.name);
            if other.is_none() || (mode == Mode::Exact && other != Some(col)) {
                let mut d = make(if other.is_none() {
                    "missing_column"
                } else {
                    "column_schema_changed"
                });
                d.column = Some(col.name.clone());
                return Ok(Some(d.values(json!(col), json!(other))));
            }
            names.push(col.name.clone());
        }
        if mode == Mode::Exact
            && let Some(extra) = right.iter().find(|c| !names.contains(&c.name))
        {
            let mut d = make("extra_column");
            d.column = Some(extra.name.clone());
            return Ok(Some(d));
        }
    }
    let query = select(table, &pk, &names);
    let (mut x, mut y) = (a.prepare(&query)?, b.prepare(&query)?);
    let (mut xs, mut ys) = (x.query([])?, y.query([])?);
    let mut l = next(&mut xs, &pk, &names)?;
    let mut r = next(&mut ys, &pk, &names)?;
    loop {
        let order = match (&l, &r) {
            (Some(a), Some(b)) => a
                .sort
                .partial_cmp(&b.sort)
                .ok_or_else(|| invalid("invalid primary key"))?,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) if mode == Mode::Exact => Ordering::Greater,
            _ => return Ok(None),
        };
        match order {
            Ordering::Less => {
                let mut d = make("missing_row");
                if let Some(row) = l {
                    d.key = Some(row.key);
                    d.expected = Some(row.values);
                }
                return Ok(Some(d));
            }
            Ordering::Greater if mode == Mode::Exact => {
                let mut d = make("extra_row");
                if let Some(row) = r {
                    d.key = Some(row.key);
                    d.actual = Some(row.values);
                }
                return Ok(Some(d));
            }
            Ordering::Equal => {
                if let (Some(left), Some(right)) = (&l, &r) {
                    for col in &names {
                        if left.values[col] != right.values[col] {
                            let mut d = make("column_changed");
                            d.key = Some(left.key.clone());
                            d.column = Some(col.clone());
                            return Ok(Some(
                                d.values(left.values[col].clone(), right.values[col].clone()),
                            ));
                        }
                    }
                }
                l = next(&mut xs, &pk, &names)?;
            }
            Ordering::Greater => {}
        }
        r = next(&mut ys, &pk, &names)?;
    }
}

pub(crate) fn preserved(
    name: &str,
    table: &str,
    a: &Path,
    b: &Path,
    ids_only: bool,
) -> Result<Option<Difference>> {
    table_diff(
        name,
        table,
        &open(a)?.conn,
        &open(b)?.conn,
        if ids_only { Mode::Ids } else { Mode::Preserve },
    )
}

fn tables(c: &Connection) -> Result<BTreeSet<String>> {
    let names = c.prepare(
            "SELECT name FROM sqlite_schema WHERE type='table' AND (name NOT GLOB 'sqlite_*' OR name='sqlite_sequence') LIMIT 4097",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<rusqlite::Result<BTreeSet<_>>>()?;
    if names.len() > 4096 {
        return Err(invalid("database exceeds 4096 tables"));
    }
    Ok(names)
}

const MAX_CONSTRAINT_ENTRIES: usize = 16_384;

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct ForeignKey {
    timing: ddl::Timing,
    table: String,
    columns: Vec<(String, Option<String>)>,
    on_update: String,
    on_delete: String,
    r#match: String,
}

fn foreign_keys(
    c: &Connection,
    table: &str,
    budget: usize,
    mut timing: Vec<ddl::Timing>,
) -> Result<Vec<ForeignKey>> {
    // SQLite assigns ids by declaration order. Use them only to group the
    // ordered column pairs, then sort whole constraints, preserving duplicates.
    let mut stmt = c.prepare(
        r#"SELECT id,"table","from","to",on_update,on_delete,match
           FROM pragma_foreign_key_list(?) ORDER BY id,seq"#,
    )?;
    let mut rows = stmt.query([table])?;
    let mut groups = BTreeMap::new();
    let mut remaining = budget;
    while let Some(row) = rows.next()? {
        remaining = remaining
            .checked_sub(1)
            .ok_or_else(|| invalid("too many index or constraint entries"))?;
        let key = match groups.entry(row.get::<_, i64>(0)?) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(ForeignKey {
                // Bundled SQLite prepends each declaration to its FK list.
                // PRAGMA id order therefore consumes DDL timing from the end.
                timing: timing
                    .pop()
                    .ok_or_else(|| invalid("missing foreign key timing"))?,
                table: row.get(1)?,
                columns: Vec::new(),
                on_update: row.get(4)?,
                on_delete: row.get(5)?,
                r#match: row.get(6)?,
            }),
        };
        // An omitted parent column list refers to its primary key.
        key.columns.push((row.get(2)?, row.get(3)?));
    }
    if !timing.is_empty() {
        return Err(invalid("unmatched foreign key timing"));
    }
    let mut keys: Vec<_> = groups.into_values().collect();
    keys.sort_unstable();
    Ok(keys)
}

// Check constraints that are invisible in table_xinfo. Use SQLite metadata
// instead of comparing the formatting of CREATE TABLE statements.
fn constraints(c: &Connection, table: &str) -> Result<Value> {
    let mut result = Vec::new();
    for sql in [
        "SELECT wr,strict FROM pragma_table_list WHERE schema='main' AND name=?",
        "SELECT i.name,i.\"unique\",i.origin,i.partial,x.seqno,x.name,x.desc,upper(x.coll) FROM pragma_index_list(?) i JOIN pragma_index_xinfo(i.name) x WHERE x.key=1 ORDER BY i.name,x.seqno",
    ] {
        let mut s = c.prepare(sql)?;
        let mut rows = s.query([table])?;
        while let Some(row) = rows.next()? {
            if result.len() >= MAX_CONSTRAINT_ENTRIES {
                return Err(invalid("too many index or constraint entries"));
            }
            let fields = (0..row.as_ref().column_count())
                .map(|i| cell(row.get_ref(i)?))
                .collect::<Result<Vec<_>>>()?;
            result.push(Value::Array(fields));
        }
    }
    let ddl::Constraints {
        checks,
        timing,
        extra,
    } = objects::table_constraints(c, table)?;
    if result.len() + checks.len() + extra.len() > MAX_CONSTRAINT_ENTRIES {
        return Err(invalid("too many index or constraint entries"));
    }
    result.extend(checks.into_iter().map(|hash| json!({"check_sha256": hash})));
    result.extend(extra);
    for key in foreign_keys(c, table, MAX_CONSTRAINT_ENTRIES - result.len(), timing)? {
        result.push(serde_json::to_value(key)?);
    }
    Ok(Value::Array(result))
}

pub(crate) fn compare(name: &str, left: &Path, right: &Path) -> Result<Option<Difference>> {
    let (a, b) = (open(left)?, open(right)?);
    // Reading the schema and pragma_table_list can resolve and cache view
    // columns. Apply the comparison limit before either connection does so.
    for db in [&a, &b] {
        db.conn.set_limit(Limit::SQLITE_LIMIT_EXPR_DEPTH, 100)?;
    }
    let (x, y) = (tables(&a.conn)?, tables(&b.conn)?);
    // Prefer missing or changed application rows over sequence metadata.
    let sequence = x
        .get("sqlite_sequence")
        .or_else(|| y.get("sqlite_sequence"));
    for table in x
        .union(&y)
        .filter(|t| *t != "sqlite_sequence")
        .chain(sequence)
    {
        if !x.contains(table) || !y.contains(table) {
            let mut d = Difference::new(
                if x.contains(table) {
                    "missing_table"
                } else {
                    "extra_table"
                },
                name,
            );
            d.table = Some(table.clone());
            return Ok(Some(d));
        }
        if let Some(d) = table_diff(name, table, &a.conn, &b.conn, Mode::Exact)? {
            return Ok(Some(d));
        }
        let (before, after) = (constraints(&a.conn, table)?, constraints(&b.conn, table)?);
        if before != after {
            let mut d = Difference::new("table_constraints_changed", name).values(before, after);
            d.table = Some(table.clone());
            return Ok(Some(d));
        }
    }
    if let Some(d) = objects::compare(name, &a.conn, &b.conn)? {
        return Ok(Some(d));
    }
    let version = |c: &Connection| c.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0));
    let (before, after) = (version(&a.conn)?, version(&b.conn)?);
    if before != after {
        return Ok(Some(
            Difference::new("user_version_changed", name).values(json!(before), json!(after)),
        ));
    }
    Ok(None)
}

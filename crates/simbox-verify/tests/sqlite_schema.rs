use rusqlite::Connection;
use serde_json::json;
use simbox_verify::{diff::diff, equiv::equiv};
use tempfile::{TempDir, tempdir};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn database(sql: &str) -> Test<TempDir> {
    let dir = tempdir()?;
    Connection::open(dir.path().join("app.db"))?.execute_batch(sql)?;
    Ok(dir)
}

#[test]
fn trigger_and_view_changes_have_the_same_witness_in_diff_and_equiv() -> Test {
    let empty = tempdir()?;
    let base = "CREATE TABLE items(id INTEGER PRIMARY KEY, label TEXT);";
    let plain = database(base)?;
    let copy = |dir: &TempDir| {
        vec![
            "cp".to_owned(),
            dir.path().join("app.db").display().to_string(),
            "app.db".to_owned(),
        ]
    };
    for (kind, ddl, formatted) in [
        (
            "trigger_changed",
            "CREATE TRIGGER guard BEFORE DELETE ON items BEGIN SELECT RAISE(ABORT,'can''t  delete'); END",
            "create trigger [guard] before delete on `items` begin
              select raise( abort, 'can''t  delete' ); /* comment */ end",
        ),
        (
            "view_changed",
            "CREATE VIEW guard AS SELECT label FROM items WHERE label='can''t  delete'",
            r#"create view "guard" as select [label] -- comment
               from "items" where `label` = 'can''t  delete'"#,
        ),
    ] {
        let original = database(&format!("{base}{ddl}"))?;
        let same = database(&format!("{base}{formatted}"))?;
        let modified = database(&format!("{base}{}", ddl.replace("  delete", " delete")))?;
        assert!(diff(original.path(), same.path())?.equivalent);
        for (a, b) in [
            (&plain, &original),
            (&original, &plain),
            (&original, &modified),
        ] {
            let direct = diff(a.path(), b.path())?;
            let d = direct.first_difference.ok_or("schema change ignored")?;
            assert_eq!(d.kind, kind);
            assert_eq!(d.key, Some(json!({"name":"guard"})));
            assert_eq!(d.expected.is_some(), a.path() != plain.path());
            assert_eq!(d.actual.is_some(), b.path() != plain.path());
            assert_ne!(d.expected, d.actual);
            let executed = equiv(empty.path(), &copy(a), &copy(b), None, 1)?;
            assert!(!executed.equivalent);
            assert_eq!(executed.first_difference, Some(d));
            assert_eq!(executed.failure_id, direct.failure_id);
        }
    }
    Ok(())
}

#[test]
fn column_witness_identifies_order_and_effective_collation() -> Test {
    let make = |columns: &str| {
        database(&format!(
            "CREATE TABLE t({columns}); INSERT INTO t(tenant,cents) VALUES ('Demo',42)"
        ))
    };
    let baseline = make("tenant TEXT COLLATE BINARY, cents INTEGER")?;
    let implicit = make("[tenant] TEXT, cents INTEGER")?;
    assert!(diff(baseline.path(), implicit.path())?.equivalent);
    let indexed = make("tenant TEXT COLLATE nocase UNIQUE, cents INTEGER")?;
    let quoted = make("tenant TEXT COLLATE [NOCASE] UNIQUE, cents INTEGER")?;
    assert!(diff(indexed.path(), quoted.path())?.equivalent);
    for (columns, field, old, new) in [
        (
            "tenant TEXT COLLATE nocase, cents INTEGER",
            "collation",
            json!("BINARY"),
            json!("NOCASE"),
        ),
        ("cents INTEGER, tenant TEXT", "ordinal", json!(0), json!(1)),
    ] {
        let candidate = make(columns)?;
        let d = diff(baseline.path(), candidate.path())?
            .first_difference
            .ok_or("lost column change")?;
        assert_eq!(d.kind, "column_schema_changed");
        assert_eq!(d.column.as_deref(), Some("tenant"));
        assert_eq!(d.expected.ok_or("missing baseline")?[field], old);
        assert_eq!(d.actual.ok_or("missing candidate")?[field], new);
    }
    Ok(())
}

#[test]
fn checks_retain_literals_nesting_and_multiplicity() -> Test {
    let make = |constraints: &str| {
        database(&format!(
            "CREATE TABLE t(a INTEGER, b TEXT DEFAULT 'CHECK (1), REFERENCES', {constraints})"
        ))
    };
    let original = make("CHECK(a>=0), CONSTRAINT guard CHECK(length(trim(b,')')) <= abs(a))")?;
    let same =
        make(r#"check (length(trim([b], ')')) <= abs("a")), /* CHECK(1) */ CHECK (`a` >= 0)"#)?;
    assert!(diff(original.path(), same.path())?.equivalent);
    for changed in [
        "CHECK(a>=0)",
        "CHECK(a>=0), CHECK(length(trim(b,'(')) <= abs(a))",
        "CHECK(a>=0), CHECK(length(trim(b,')')) < abs(a))",
        "CHECK(a>=0), CHECK(a>=0), CHECK(length(trim(b,')')) <= abs(a))",
    ] {
        let candidate = make(changed)?;
        let result = diff(original.path(), candidate.path())?;
        assert_eq!(
            result.first_difference.ok_or("lost CHECK")?.kind,
            "table_constraints_changed"
        );
        assert_eq!(
            result.failure_id,
            diff(same.path(), candidate.path())?.failure_id
        );
    }
    let inline = database("CREATE TABLE t(a INTEGER CHECK(a>=0))")?;
    let unguarded = database("CREATE TABLE t(a INTEGER /* CHECK(a>=0) */)")?;
    assert!(!diff(inline.path(), unguarded.path())?.equivalent);
    Ok(())
}

#[test]
fn ddl_preserves_token_boundaries_and_keyword_context() -> Test {
    for (left, right) in [
        ("TRUE", "[TRUE]"),
        ("x'1234'", "1234"),
        ("'from   items'", "'from items'"),
        ("'CHECK(a)'", "'check(a)'"),
    ] {
        let make = |expression: &str| database(&format!("CREATE VIEW v AS SELECT {expression}"));
        assert!(!diff(make(left)?.path(), make(right)?.path())?.equivalent);
    }
    let a = database("CREATE TABLE t(initially deferred)")?;
    let b = database("CREATE TABLE t([initially] DEFERRED)")?;
    assert!(diff(a.path(), b.path())?.equivalent);
    Ok(())
}

#[test]
fn foreign_key_timing_follows_each_constraint_across_reordering() -> Test {
    let make = |inline: &str, first: &str, second: &str| {
        database(&format!(
            "CREATE TABLE p(id PRIMARY KEY);
         CREATE TABLE parent(a,b,PRIMARY KEY(a,b));
         CREATE TABLE child(id REFERENCES p {inline}, x, y, u, v, {first}, {second})"
        ))
    };
    let first = "FOREIGN KEY(x,y) REFERENCES parent(a,b) DEFERRABLE INITIALLY DEFERRED";
    let second = "FOREIGN KEY(u,v) REFERENCES parent(a,b) NOT DEFERRABLE";
    let original = make("DEFERRABLE INITIALLY IMMEDIATE", first, second)?;
    let reordered = make(
        "deferrable",
        second,
        "foreign key ([x],`y`) references parent(a,b) deferrable /* NOT */ initially deferred",
    )?;
    assert!(diff(original.path(), reordered.path())?.equivalent);
    for candidate in [
        make("NOT DEFERRABLE", first, second)?,
        make("DEFERRABLE INITIALLY DEFERRED", first, second)?,
        make(
            "DEFERRABLE",
            &first.replace("x,y", "u,v"),
            &second.replace("u,v", "x,y"),
        )?,
        make(
            "DEFERRABLE",
            &first.replace("DEFERRABLE", "NOT DEFERRABLE"),
            second,
        )?,
    ] {
        let d = diff(original.path(), candidate.path())?
            .first_difference
            .ok_or("lost FK timing")?;
        assert_eq!(d.kind, "table_constraints_changed");
        assert_eq!(d.table.as_deref(), Some("child"));
    }
    Ok(())
}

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

fn execute(a: &TempDir, b: &TempDir) -> Test<simbox_verify::equiv::Equivalence> {
    let copy = |dir: &TempDir| {
        vec![
            "cp".to_owned(),
            dir.path().join("app.db").display().to_string(),
            "app.db".to_owned(),
        ]
    };
    Ok(equiv(tempdir()?.path(), &copy(a), &copy(b), None, 1)?)
}

#[test]
fn trigger_and_view_changes_have_the_same_witness_in_diff_and_equiv() -> Test {
    let base = "CREATE TABLE items(id INTEGER PRIMARY KEY, label TEXT);";
    let plain = database(base)?;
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
            let executed = execute(a, b)?;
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

#[test]
fn view_column_names_are_observable_in_diff_and_equiv() -> Test {
    for (suffix, equal) in [("", false), (" AS x", true)] {
        let make =
            |expr: &str| database(&format!("CREATE VIEW v AS SELECT 0 AS id, {expr}{suffix}"));
        let (a, b) = (make("1+2")?, make("1 + 2")?);
        let direct = diff(a.path(), b.path())?;
        let executed = execute(&a, &b)?;
        assert_eq!(direct.equivalent, equal);
        assert_eq!(executed.equivalent, equal);
        assert_eq!(direct.first_difference, executed.first_difference);
    }
    Ok(())
}

#[test]
fn unresolved_views_use_exact_source_without_evaluating_the_view() -> Test {
    for source in ["v", "missing_table"] {
        let make = |expr: &str| database(&format!("CREATE VIEW v AS SELECT {expr} FROM {source}"));
        let (a, b, c) = (make("1+2")?, make("1+2")?, make("1 + 2")?);
        assert!(diff(a.path(), b.path())?.equivalent);
        assert!(!diff(a.path(), c.path())?.equivalent);
    }
    Ok(())
}

#[test]
fn trigger_order_only_matters_within_the_same_table_timing_and_event() -> Test {
    let make = |triggers: &[&str]| {
        database(&format!(
            "CREATE TABLE t(x); CREATE TABLE other(x); CREATE TABLE log(value); {}",
            triggers.join(" ")
        ))
    };
    let first = "CREATE TRIGGER a INSERT ON t BEGIN INSERT INTO log VALUES (1); END;";
    let second = "CREATE TRIGGER b BEFORE INSERT ON T BEGIN INSERT INTO log VALUES (2); END;";
    let independent = "CREATE TRIGGER c AFTER INSERT ON t BEGIN SELECT 1; END;
                       CREATE TRIGGER d BEFORE DELETE ON t BEGIN SELECT 1; END;
                       CREATE TRIGGER e BEFORE INSERT ON other BEGIN SELECT 1; END;
                       CREATE VIEW entries AS SELECT * FROM log;";
    let original = make(&[first, independent, second])?;
    let reordered = make(&[second, independent, first])?;
    let same = make(&[independent, first, second])?;
    assert!(diff(original.path(), same.path())?.equivalent);
    let d = diff(original.path(), reordered.path())?
        .first_difference
        .ok_or("lost trigger order")?;
    assert_eq!(d.kind, "trigger_changed");
    assert_eq!(execute(&original, &reordered)?.first_difference, Some(d));
    let observe = |dir: &TempDir| -> Test<i64> {
        let db = Connection::open(dir.path().join("app.db"))?;
        db.execute("INSERT INTO t VALUES (0)", [])?;
        Ok(
            db.query_row("SELECT value FROM log ORDER BY rowid LIMIT 1", [], |row| {
                row.get(0)
            })?,
        )
    };
    assert_ne!(observe(&original)?, observe(&reordered)?);
    Ok(())
}

#[test]
fn fallback_keyword_identifiers_and_operators_keep_their_roles() -> Test {
    for word in ["key", "initially", "action", "end"] {
        let make = |id: &str, op: &str| {
            database(&format!(
                "CREATE TABLE t([{word}] TEXT CHECK({id} {op} 'a%'));
             CREATE VIEW v AS SELECT {id} FROM t WHERE {id} {op} 'a%';
             CREATE TRIGGER tr BEFORE INSERT ON t WHEN NEW.{id} {op} 'a%'
             BEGIN SELECT CASE WHEN NEW.{id} IS NULL THEN 1 ELSE 2 end; END;"
            ))
        };
        let a = make(word, "LIKE")?;
        let b = make(&format!("[{word}]"), "like")?;
        assert!(diff(a.path(), b.path())?.equivalent, "{word}");
        assert!(execute(&a, &b)?.equivalent, "{word}");
    }
    Ok(())
}

#[test]
fn foreign_keys_retain_actions_and_duplicate_declarations() -> Test {
    let make = |fk: &str| {
        database(&format!(
            "CREATE TABLE p(id PRIMARY KEY); CREATE TABLE child(a, {fk})"
        ))
    };
    let key = "FOREIGN KEY(a) REFERENCES p ON UPDATE CASCADE ON DELETE SET NULL DEFERRABLE INITIALLY DEFERRED";
    let original = make(key)?;
    for changed in [
        key.replace("CASCADE", "RESTRICT"),
        key.replace("SET NULL", "CASCADE"),
        format!("{key}, {key}"),
    ] {
        let candidate = make(&changed)?;
        assert_eq!(
            diff(original.path(), candidate.path())?
                .first_difference
                .ok_or("lost foreign key")?
                .kind,
            "table_constraints_changed"
        );
    }
    Ok(())
}

#[test]
fn repeated_view_names_are_stable_across_connections() -> Test {
    let original = database("CREATE VIEW v AS SELECT 1,1,1,1,1,1,1,1+2")?;
    let copy = tempdir()?;
    std::fs::copy(original.path().join("app.db"), copy.path().join("app.db"))?;
    let changed = database("CREATE VIEW v AS SELECT 1,1,1,1,1,1,1,1 + 2")?;
    let mismatch = diff(original.path(), changed.path())?;
    assert!(!mismatch.equivalent);
    for _ in 0..4 {
        assert!(diff(original.path(), copy.path())?.equivalent);
        assert!(execute(&original, &copy)?.equivalent);
        assert_eq!(
            diff(original.path(), changed.path())?.failure_id,
            mismatch.failure_id
        );
    }
    let explicit = |suffix| {
        database(&format!(
            "CREATE VIEW v AS SELECT 1,1,1,1,1,1 AS [1:{suffix}]"
        ))
    };
    assert!(!diff(explicit(123)?.path(), explicit(456)?.path())?.equivalent);
    Ok(())
}

#[test]
fn fallback_with_and_match_are_names_in_operand_positions() -> Test {
    let make = |check: &str| {
        database(&format!(
            "CREATE TABLE t([with] INT, [match] INT, CHECK({check}))"
        ))
    };
    for (bare, quoted) in [
        ("with > 0", "[with] > 0"),
        ("with MATCH 'x'", "[with] MATCH 'x'"),
        ("with MATCH ('x')", "[with] MATCH ('x')"),
        (
            "CAST(with MATCH ('x') AS MATERIALIZED(2))",
            "CAST([with] MATCH ('x') AS MATERIALIZED(2))",
        ),
        ("with NOT MATCH 'x'", "[with] NOT MATCH 'x'"),
        ("with LIKE 'x'", "[with] LIKE 'x'"),
        ("with IN (1,2)", "[with] IN (1,2)"),
        ("with BETWEEN 1 AND 2", "[with] BETWEEN 1 AND 2"),
        ("NOT match", "NOT [match]"),
    ] {
        assert!(
            diff(make(bare)?.path(), make(quoted)?.path())?.equivalent,
            "{bare}"
        );
    }
    let controls = |keyword: &str, op: &str, column: &str| {
        database(&format!(
            "CREATE VIEW v AS {keyword} cte AS (SELECT 1 AS x) SELECT x FROM cte;
             CREATE VIEW nested AS SELECT * FROM (
               {keyword} match(x) AS NOT MATERIALIZED (VALUES ('a')) SELECT x FROM match
             );
             CREATE VIEW r AS {keyword} RECURSIVE t(x) AS (VALUES (1)) SELECT x FROM t;
             CREATE TABLE items(x, [with]);
             CREATE TRIGGER tr AFTER INSERT ON items WHEN NEW.x NOT {op} 'b'
             BEGIN SELECT coalesce({column} {op} ('x'), 0) FROM items; END;"
        ))
    };
    assert!(
        diff(
            controls("WITH", "MATCH", "with")?.path(),
            controls("with", "match", "[with]")?.path()
        )?
        .equivalent
    );
    Ok(())
}

#[test]
fn unbounded_accepts_implicit_column_aliases_outside_frames() -> Test {
    for expr in [
        "{} preceding",
        "{} following",
        "x BETWEEN 0 AND {} following",
    ] {
        let make = |name: &str| {
            database(&format!(
                "CREATE TABLE t(x, [unbounded]); CREATE VIEW v AS SELECT {} FROM t",
                expr.replace("{}", name)
            ))
        };
        let a = make("unbounded")?;
        let b = make("[unbounded]")?;
        assert!(diff(a.path(), b.path())?.equivalent, "{expr}");
        assert!(execute(&a, &b)?.equivalent, "{expr}");
    }
    Ok(())
}

#[test]
fn frame_keyword_is_distinct_from_a_column_named_unbounded() -> Test {
    for frame in [
        "ROWS unbounded PRECEDING",
        "ROWS BETWEEN unbounded PRECEDING AND CURRENT ROW",
        "RANGE BETWEEN unbounded PRECEDING AND UNBOUNDED FOLLOWING",
        "GROUPS BETWEEN CURRENT ROW AND unbounded FOLLOWING",
    ] {
        let make = |bound: &str| {
            database(&format!(
                "CREATE TABLE t(x, [unbounded]);
                 CREATE VIEW v AS SELECT sum(x) OVER (ORDER BY x {}) AS total FROM t",
                frame.replace("unbounded", bound)
            ))
        };
        let keyword = make("unbounded")?;
        let quoted = make("[unbounded]")?;
        assert!(
            diff(keyword.path(), make("UNBOUNDED")?.path())?.equivalent,
            "{frame}"
        );
        let d = diff(keyword.path(), quoted.path())?
            .first_difference
            .ok_or("lost frame bound")?;
        assert_eq!(d.kind, "view_changed", "{frame}");
    }
    Ok(())
}

#[test]
fn expression_depth_is_bounded_before_table_list_resolves_views() -> Test {
    let make = |terms: usize| {
        database(&format!(
            "CREATE TABLE t(x); CREATE VIEW v AS SELECT {} AS total FROM t",
            vec!["x"; terms].join("+")
        ))
    };
    let shallow = make(50)?;
    assert!(diff(shallow.path(), shallow.path())?.equivalent);
    let deep = make(125)?;
    let err = diff(deep.path(), deep.path()).unwrap_err();
    assert!(err.to_string().contains("maximum depth 100"), "{err}");
    Ok(())
}

#[test]
fn empty_tables_keep_index_formulas_generated_values_and_conflict_targets() -> Test {
    for (schema, left, right) in [
        ("t(k,a); CREATE INDEX i ON t(k) WHERE ?", "a>0", "a>10"),
        (
            "t(name); CREATE INDEX i ON t(?)",
            "lower(name)",
            "upper(name)",
        ),
        ("t(v); CREATE UNIQUE INDEX i ON t(?)", "abs(v)", "-v"),
        ("t(a,b INT GENERATED ALWAYS AS (?) STORED)", "a*2", "a*3"),
        ("t(a,b AS (?) VIRTUAL)", "a*2", "a*3"),
        (
            "t(x ?)",
            "NULL ON CONFLICT IGNORE NOT NULL",
            "NULL NOT NULL ON CONFLICT IGNORE",
        ),
        ("t(a,b AS (a || '?'))", "Ab", "ab"),
        ("t(a,b AS (a || x'?'))", "AB", "CD"),
        ("t(a); CREATE INDEX i ON t(lower(a) ?)", "ASC", "DESC"),
        ("t(a UNIQUE ON CONFLICT ?)", "IGNORE", "ABORT"),
        ("t(a,b,UNIQUE(a,b) ON CONFLICT ?)", "IGNORE", "ABORT"),
        (
            "t(?)",
            "a UNIQUE ON CONFLICT IGNORE,b UNIQUE",
            "a UNIQUE,b UNIQUE ON CONFLICT IGNORE",
        ),
        (
            "t(a,b,?)",
            "UNIQUE(a) ON CONFLICT IGNORE, UNIQUE(b)",
            "UNIQUE(a), UNIQUE(b) ON CONFLICT IGNORE",
        ),
        ("t(a); CREATE INDEX i ON t(a) WHERE a='?'", "x  y", "x y"),
    ] {
        let make = |part| database(&format!("CREATE TABLE {}", schema.replace('?', part)));
        let (a, b) = (make(left)?, make(right)?);
        let direct = diff(a.path(), b.path())?;
        let d = direct.first_difference.ok_or("lost SQLite constraint")?;
        assert_eq!(d.kind, "table_constraints_changed", "{schema}");
        assert_ne!(d.expected, d.actual);
        let executed = execute(&a, &b)?;
        assert_eq!(executed.first_difference, Some(d));
        assert_eq!(executed.failure_id, direct.failure_id);
    }
    Ok(())
}

#[test]
fn expression_formatting_and_quoted_identifiers_keep_the_same_schema() -> Test {
    let sql = "CREATE TABLE t(a INT UNIQUE ON CONFLICT IGNORE,
               b INT GENERATED ALWAYS AS (abs(a*2)) STORED);
               CREATE INDEX i ON t(lower(b) COLLATE nocase) WHERE a > 0";
    let original = database(sql)?;
    let formatted = database(
        r#"create table [t] ("a" int unique on /* ignore */ conflict ignore,
               b int as (ABS( [a] * 2 )) stored);
               create index "i" on t (LOWER( [B] ) COLLATE NOCASE ASC) -- WHERE a < 0
               where `a`>0"#,
    )?;
    for same in [database(sql)?, formatted] {
        assert!(diff(original.path(), same.path())?.equivalent);
    }
    Ok(())
}

#[test]
fn equivalent_constraints_and_expression_spellings_compare_equal() -> Test {
    for (left, right) in [
        (
            "a UNIQUE ON CONFLICT IGNORE,b",
            "a,b,UNIQUE(A) ON CONFLICT IGNORE",
        ),
        (
            "a INT PRIMARY KEY ON CONFLICT REPLACE",
            "a INT,PRIMARY KEY([a]) ON CONFLICT REPLACE",
        ),
        ("a UNIQUE", "a UNIQUE ON CONFLICT ABORT"),
        ("a NOT NULL", "a NOT NULL ON CONFLICT IGNORE NOT NULL"),
        ("a", "a NULL ON CONFLICT IGNORE"),
        ("a,CHECK(a>0)", "a,CHECK(a>0) ON CONFLICT IGNORE"),
        ("a,b AS (a*2)", "a,b AS (A*2)"),
        ("a,b AS (a*2)", r#"a,b AS ("A"*2)"#),
    ] {
        let make = |body: &str| database(&format!("CREATE TABLE t({body})"));
        assert!(
            diff(make(left)?.path(), make(right)?.path())?.equivalent,
            "{left} vs {right}"
        );
    }
    Ok(())
}

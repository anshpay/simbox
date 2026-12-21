use rusqlite::Connection;
use serde_json::json;
use simbox_verify::{diff::diff, file_sha256, oracle::verify, spec::PinnedSpec};
use std::{fs, path::Path};
use tempfile::tempdir;

type Test = Result<(), Box<dyn std::error::Error>>;

fn pin(file: &Path, body: &str) -> simbox_verify::Result<PinnedSpec> {
    fs::write(file, format!("version = 1\n[[invariants]]\n{body}"))?;
    PinnedSpec::load(file, Some(&file_sha256(file)?))
}

#[test]
fn nonfinite_values_never_become_null_expectations() -> Test {
    let tmp = tempdir()?;
    let spec = tmp.path().join("test.simspec");
    for expected in ["nan", "inf", "-inf", "{k=[1,nan]}"] {
        for predicate in [
            "kind='json_field_equals'\npath='a.json'\npointer='/x'",
            "kind='sqlite_query_assert'\npath='x.db'\nquery='SELECT NULL'",
        ] {
            assert!(pin(&spec, &format!("{predicate}\nexpected={expected}")).is_err());
        }
    }
    assert!(
        pin(
            &spec,
            "kind='json_field_equals'\npath='a.json'\npointer='/x'\nexpected={k=[1, 1.5]}"
        )
        .is_ok()
    );
    Ok(())
}

#[test]
fn numeric_comparisons_are_exact_across_sqlite_storage_classes() -> Test {
    let w = tempdir()?;
    let meta = tempdir()?;
    Connection::open(w.path().join("x.db"))?
        .execute_batch("CREATE TABLE holdings(qty REAL); INSERT INTO holdings VALUES(42)")?;
    for (actual, op, expected, passed) in [
        ("SUM(qty) FROM holdings", "==", "42", true),
        ("SUM(qty) FROM holdings", "!=", "42", false),
        ("SUM(qty) FROM holdings", "<=", "42", true),
        ("SUM(qty) FROM holdings", ">=", "42", true),
        ("42", "=", "42.0", true),
        ("42", "!=", "42.5", true),
        ("-0.0", "==", "0", true),
        ("NULL", "==", "0", false),
        ("NULL", "!=", "0.0", true),
        ("CAST(42 AS TEXT)", "==", "42", false),
        ("9007199254740993", "==", "9007199254740992.0", false),
        ("9007199254740992.0", "!=", "9007199254740993", true),
        ("9007199254740993", "<=", "9007199254740992.0", false),
        ("9007199254740992.0", "<", "9007199254740993", true),
        ("-9007199254740993", ">=", "-9007199254740992.0", false),
        ("-3", ">", "-3.5", true),
        ("3", "<", "3.5", true),
        ("0", ">=", "0.25", false),
        ("1e30", ">", "9223372036854775807", true),
        ("-9223372036854775808", "==", "-9223372036854775808.0", true),
        ("-9223372036854775808.0", "==", "-9223372036854775808", true),
        ("9223372036854775807", "==", "9223372036854775807", true),
        ("9223372036854775807", "<", "9223372036854775808.0", true),
        ("9223372036854775808.0", "==", "9223372036854775807", false),
        ("9223372036854775808.0", ">", "9223372036854775807", true),
        ("CAST(42 AS BLOB)", "==", "42", false),
        ("CAST(42 AS BLOB)", "==", "{blob_hex='3432'}", true),
        ("1e999", "==", "1.0", false),
        ("1e999", "==", "{real='inf'}", true),
        ("-1e999", "!=", "0", true),
    ] {
        let spec = pin(
            &meta.path().join("test.simspec"),
            &format!(
                "kind='sqlite_query_assert'\npath='x.db'\nquery='SELECT {actual}'\nop='{op}'\nexpected={expected}"
            ),
        )?;
        assert_eq!(
            verify(&spec, w.path(), None)?.passed,
            passed,
            "{actual} {op} {expected}"
        );
    }
    Ok(())
}

#[test]
fn empty_keys_fall_back_to_operation_identity() -> Test {
    let w = tempdir()?;
    let meta = tempdir()?;
    let spec = pin(
        &meta.path().join("test.simspec"),
        "kind='http_at_most_once'\npath='http.json'",
    )?;
    for id in [json!("refund-42"), json!(42)] {
        let request = |key: &str, amount: i32| json!({"method":"POST","path":"/refund","status":201,"idempotency_key":key,"body":{"op_id":id,"amount":amount}});
        for (key, passed) in [("", false), ("second", true)] {
            fs::write(
                w.path().join("http.json"),
                serde_json::to_vec(&[request("", 3), request(key, 4)])?,
            )?;
            assert_eq!(verify(&spec, w.path(), None)?.passed, passed);
        }
    }
    Ok(())
}

#[test]
fn migration_version_and_next_generated_key_are_observable() -> Test {
    let (a, b) = (tempdir()?, tempdir()?);
    let setup = "CREATE TABLE t(id INTEGER PRIMARY KEY AUTOINCREMENT); CREATE TABLE u(id INTEGER PRIMARY KEY AUTOINCREMENT);";
    let x = Connection::open(a.path().join("app.db"))?;
    let y = Connection::open(b.path().join("app.db"))?;
    x.execute_batch(setup)?;
    y.execute_batch(setup)?;
    x.execute_batch("INSERT INTO t VALUES(1);INSERT INTO u VALUES(1);")?;
    y.execute_batch("INSERT INTO u VALUES(1);INSERT INTO t VALUES(1);")?;
    assert!(diff(a.path(), b.path())?.equivalent);
    y.execute_batch("PRAGMA user_version=2")?;
    assert_eq!(
        diff(a.path(), b.path())?
            .first_difference
            .ok_or("lost schema version")?
            .kind,
        "user_version_changed"
    );
    y.execute_batch("PRAGMA user_version=0;INSERT INTO t VALUES(42);DELETE FROM t WHERE id=42;")?;
    let d = diff(a.path(), b.path())?
        .first_difference
        .ok_or("lost high water mark")?;
    assert_eq!(d.table.as_deref(), Some("sqlite_sequence"));
    assert_eq!(d.key, Some(json!({"name":"t"})));
    assert_eq!((d.expected, d.actual), (Some(json!(1)), Some(json!(42))));
    Ok(())
}

#[test]
fn ordinary_dictionary_keys_cannot_impersonate_typed_values() -> Test {
    let (a, b) = (tempdir()?, tempdir()?);
    for (name, left, right) in [
        (
            "p.plist",
            "<plist version=\"1.0\"><data>AA==</data></plist>",
            "<plist version=\"1.0\"><dict><key>$data</key><string>00</string></dict></plist>",
        ),
        (
            "p.toml",
            "value=2026-01-01",
            "value={'$datetime'='2026-01-01'}",
        ),
        (
            "p.toml",
            "value={'$datetime'='2026-01-01'}",
            "value={'$$datetime'='2026-01-01'}",
        ),
    ] {
        fs::write(a.path().join(name), left)?;
        fs::write(b.path().join(name), right)?;
        assert!(!diff(a.path(), b.path())?.equivalent);
        fs::remove_file(a.path().join(name))?;
        fs::remove_file(b.path().join(name))?;
    }
    Ok(())
}

#[test]
fn failure_id_binds_the_failing_rule_and_pin() -> Test {
    let w = tempdir()?;
    let meta = tempdir()?;
    let file = meta.path().join("x.simspec");
    let body = "kind='sqlite_query_assert'\npath='x.db'\nquery='SELECT count(*) FROM expenses'\nexpected=0\n[[invariants]]\nkind='sqlite_query_assert'\npath='x.db'\nquery='SELECT count(*) FROM refunds'\nexpected=0";
    let spec = pin(&file, body)?;
    let c = Connection::open(w.path().join("x.db"))?;
    c.execute_batch(
        "CREATE TABLE expenses(id); CREATE TABLE refunds(id); INSERT INTO expenses VALUES(1)",
    )?;
    let id = verify(&spec, w.path(), None)?
        .failure_id
        .ok_or("first predicate passes")?;
    assert_eq!(
        verify(&spec, w.path(), None)?.failure_id.as_ref(),
        Some(&id)
    );
    c.execute_batch("DELETE FROM expenses; INSERT INTO refunds VALUES(1)")?;
    drop(c);
    let second = verify(&spec, w.path(), None)?
        .failure_id
        .ok_or("second predicate passes")?;
    assert_ne!(id, second);
    let changed = pin(&file, &format!("{body}\n# revision"))?;
    assert_ne!(
        verify(&changed, w.path(), None)?.failure_id.as_ref(),
        Some(&second)
    );
    Ok(())
}

#[test]
fn ambiguous_json_cannot_hide_a_change_or_an_extra_commit() -> Test {
    let (a, b) = (tempdir()?, tempdir()?);
    let clean = r#"{"prefs":{"enabled":true}}"#;
    let ambiguous = r#"{"prefs":{"enabled":false,"\u0065nabled":true}}"#;
    fs::write(a.path().join("prefs.json"), clean)?;
    fs::write(b.path().join("prefs.json"), ambiguous)?;
    assert!(diff(a.path(), b.path()).is_err());
    let meta = tempdir()?;
    let spec = pin(
        &meta.path().join("check.simspec"),
        "kind='json_field_equals'\npath='prefs.json'\npointer='/prefs/enabled'\nexpected=true",
    )?;
    assert!(verify(&spec, b.path(), None).is_err());
    fs::write(b.path().join("prefs.json"), clean)?;
    for body in [ambiguous.to_owned(), serde_json::to_string(ambiguous)?] {
        let record = format!(r#"{{"method":"POST","path":"/","status":201,"body":{body}}}"#);
        for path in [a.path(), b.path()] {
            fs::write(path.join("wire.jsonl"), &record)?;
        }
        assert!(diff(a.path(), b.path()).is_err());
    }
    Ok(())
}

#[test]
fn sqlite_blob_and_infinite_values_remain_distinct_in_snapshots() -> Test {
    let make = |value: &str| -> Result<_, Box<dyn std::error::Error>> {
        let dir = tempdir()?;
        Connection::open(dir.path().join("app.db"))?.execute_batch(&format!(
            "CREATE TABLE t(x); INSERT INTO t VALUES ({value})"
        ))?;
        Ok(dir)
    };
    for (value, other) in [
        ("1e999", "-1e999"),
        ("1e999", "NULL"),
        ("x'3432'", "'42'"),
        ("x'3432'", "42"),
    ] {
        let original = make(value)?;
        assert!(diff(original.path(), make(value)?.path())?.equivalent);
        let d = diff(original.path(), make(other)?.path())?
            .first_difference
            .ok_or("lost storage class")?;
        assert_eq!(d.kind, "column_changed");
        assert_ne!(d.expected, d.actual);
    }
    Ok(())
}

#[test]
fn exact_decimal_semantics_across_documents_and_pinned_expectations() -> Test {
    let (a, b, tmp) = (tempdir()?, tempdir()?, tempdir()?);
    for (left, right, equal) in [
        ("1.00", "1e0", true),
        ("42.00", "42", true),
        ("-0.0", "0", true),
        ("100", "1e2", true),
        ("1e-999", "10e-1000", true),
        ("1e999", "10e998", true),
        (
            "123456789012345678901234567890.00",
            "123456789012345678901234567890",
            true,
        ),
        ("9007199254740993", "9007199254740992", false),
        ("0.12345678901234567891", "0.12345678901234567892", false),
        ("9007199254740993.0", "9007199254740993", true),
    ] {
        for ext in ["json", "toml"] {
            let name = format!("v.{ext}");
            for (dir, n) in [(&a, left), (&b, right)] {
                let doc = if ext == "json" {
                    format!(r#"{{"v":[{n}]}}"#)
                } else {
                    format!("v=[{n}]")
                };
                fs::write(dir.path().join(&name), doc)?;
            }
            assert_eq!(
                diff(a.path(), b.path())?.equivalent,
                equal,
                "{left} {right} {ext}"
            );
            let spec = pin(
                &tmp.path().join("case.simspec"),
                &format!(
                    "kind='json_field_equals'\npath='{name}'\npointer='/v'\nexpected=[{right}]"
                ),
            )?;
            assert_eq!(
                verify(&spec, a.path(), None)?.passed,
                equal,
                "{left} {right} {ext}"
            );
            for dir in [&a, &b] {
                fs::remove_file(dir.path().join(&name))?;
            }
        }
    }
    Ok(())
}

#[test]
fn http_fallback_identity_uses_exact_nested_numbers_and_diff_tracks_ack() -> Test {
    let (a, b, tmp) = (tempdir()?, tempdir()?, tempdir()?);
    let spec = pin(
        &tmp.path().join("case.simspec"),
        "kind='http_at_most_once'\nmethod='POST'\npath='wire.http.json'",
    )?;
    let post = |n: &str, ack: bool| {
        format!(
            r#"{{"method":"POST","path":"/","status":201,"acknowledged":{ack},"body":{{"items":[{n}]}}}}"#
        )
    };
    for (left, right, duplicate) in [
        ("42.0", "42.00", true),
        ("1e2", "100", true),
        ("-0.0", "0", true),
        ("9007199254740993.1", "9007199254740993.2", false),
    ] {
        fs::write(
            a.path().join("wire.http.json"),
            format!("[{},{}]", post(left, true), post(right, false)),
        )?;
        assert_eq!(verify(&spec, a.path(), None)?.passed, !duplicate);
    }
    for (dir, ack) in [(&a, true), (&b, false)] {
        fs::write(
            dir.path().join("wire.http.json"),
            format!("[{}]", post("42", ack)),
        )?;
    }
    let change = diff(a.path(), b.path())?
        .first_difference
        .ok_or("missed ack")?;
    assert_eq!(change.pointer.as_deref(), Some("/0/acknowledged"));
    Ok(())
}

#[test]
fn convergence_compares_exact_decimals_across_formats_but_keeps_plist_types() -> Test {
    let (world, tmp) = (tempdir()?, tempdir()?);
    let write_plist = |name: &str, amount: &str| {
        fs::write(
            world.path().join(name),
            format!(r#"<plist version="1.0"><dict><key>amount</key>{amount}</dict></plist>"#),
        )
    };
    let rule = |backend: &str, participants: &str| {
        pin(
            &tmp.path().join("case.simspec"),
            &format!("kind='world_converged'\nbackend='{backend}'\nparticipants=[{participants}]"),
        )
    };
    fs::write(world.path().join("a.json"), r#"{"amount":1.50}"#)?;
    fs::write(world.path().join("b.toml"), "amount=15e-1")?;
    for (backend, participants) in [
        ("a.json", "'c.plist'"),
        ("c.plist", "'a.json','b.toml'"),
        ("b.toml", "'c.plist'"),
    ] {
        let spec = rule(backend, participants)?;
        write_plist("c.plist", "<real>1.5</real>")?;
        assert!(verify(&spec, world.path(), None)?.passed);
        write_plist("c.plist", "<real>1.51</real>")?;
        let d = verify(&spec, world.path(), None)?
            .first_difference
            .ok_or("missed amount")?;
        assert_eq!(d.kind, "world_diverged");
        assert_eq!(d.pointer.as_deref(), Some("/amount"));
    }
    write_plist("c.plist", "<real>1.0</real>")?;
    write_plist("d.plist", "<integer>1</integer>")?;
    fs::write(world.path().join("a.json"), r#"{"amount":1}"#)?;
    let spec = rule("c.plist", "'a.json','d.plist'")?;
    let d = verify(&spec, world.path(), None)?
        .first_difference
        .ok_or("lost plist type")?;
    assert_eq!(d.path, "d.plist");
    Ok(())
}

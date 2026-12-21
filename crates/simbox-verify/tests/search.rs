use serde_json::json;
use simbox_verify::{
    bisect::{Revision, Verdict, search},
    shrink::ddmin,
};

#[test]
fn ddmin_preserves_signature_and_checks_empty() -> simbox_verify::Result<()> {
    let trace = (0..25).map(|i| json!(i)).collect();
    let r = ddmin(trace, 3, |seq| {
        Ok(if seq.contains(&json!(7)) && seq.contains(&json!(21)) {
            Some("target".into())
        } else if seq.contains(&json!(7)) {
            Some("different".into())
        } else {
            None
        })
    })?;
    assert_eq!(r.trace, vec![json!(7), json!(21)]);
    assert!(r.other_failures > 0 && r.passes > 0 && r.failures > 0);
    assert_eq!(r.passes + r.other_failures + r.failures, 3 * r.probes);
    let empty = ddmin(vec![json!(1)], 1, |_| Ok(Some("always".into())))?;
    assert!(empty.trace.is_empty());
    let again = ddmin(empty.trace, 2, |_| Ok(Some("always".into())))?;
    assert!(again.trace.is_empty());
    assert_eq!(again.original_steps, 0);
    assert_eq!(again.failures, 2 * again.probes);
    assert!(ddmin(vec![], 1, |_| Ok(None)).is_err());
    let mut toggle = false;
    assert!(
        ddmin(vec![json!(1)], 2, |_| {
            toggle = !toggle;
            Ok(toggle.then(|| "flaky".into()))
        })
        .is_err()
    );
    assert!(ddmin(vec![json!(1)], 1, |_| Ok(None)).is_err());
    Ok(())
}

#[test]
fn exact_rechecks_neighbors_and_gaps_never_count_as_passes() -> simbox_verify::Result<()> {
    let pin = "a".repeat(64);
    let history = (0..64)
        .map(|i| Revision {
            revision: format!("r{i:02}"),
            artifact_sha256: pin.clone(),
            world: None,
        })
        .collect::<Vec<_>>();
    let mut calls = Vec::new();
    let exact = search(&history, &pin, &pin, |r| {
        calls.push(r.revision.clone());
        Ok(Some(r.revision.as_str() < "r24"))
    })?;
    assert_eq!(exact.verdict, Verdict::Exact);
    assert!(exact.probes <= 11);
    assert_eq!(calls[calls.len() - 2..], ["r23", "r24"]);
    let range = search(&history, &pin, &pin, |r| {
        Ok(match r.revision.as_str() {
            "r23" | "r24" => None,
            v => Some(v < "r24"),
        })
    })?;
    assert_eq!(range.verdict, Verdict::Range);
    assert_eq!(range.last_good.map(|r| r.revision), Some("r22".into()));
    assert_eq!(range.first_bad.map(|r| r.revision), Some("r25".into()));
    let mut probes = 0;
    let unstable = search(&history[..2], &pin, &pin, |_| {
        probes += 1;
        Ok(Some(probes == 1))
    })?;
    assert_eq!(unstable.verdict, Verdict::Inconclusive);
    assert!(search(&history, "oops", &pin, |_| Ok(None)).is_err());
    Ok(())
}

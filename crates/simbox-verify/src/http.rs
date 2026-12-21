use crate::{
    Result,
    diff::{Difference, fields},
    invalid, parse_json,
    world::read,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

pub(crate) fn is_transcript(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    ["http", "wire", "transcript"].iter().any(|tag| {
        ["json", "jsonl", "ndjson"]
            .iter()
            .any(|ext| name == format!("{tag}.{ext}") || name.ends_with(&format!(".{tag}.{ext}")))
    })
}

#[derive(Serialize, Deserialize)]
struct Mutation {
    method: String,
    path: String,
    status: u16,
    #[serde(default)]
    body: Value,
    #[serde(default, alias = "op_id")]
    idempotency_key: Option<String>,
    #[serde(default)]
    committed: Option<bool>,
    #[serde(default)]
    acknowledged: Option<bool>,
}

fn mutations(path: &Path) -> Result<Vec<Mutation>> {
    let bytes = read(path)?;
    let mut records: Vec<Mutation> = if path.extension().is_some_and(|e| e == "json") {
        serde_json::from_value(parse_json(&bytes)?)?
    } else {
        bytes
            .split(|b| *b == b'\n')
            .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
            .map(|line| Ok(serde_json::from_value(parse_json(line)?)?))
            .collect::<Result<_>>()?
    };
    for record in &mut records {
        record.method.make_ascii_uppercase();
        if record.path.is_empty()
            || record.method.is_empty()
            || !(100..600).contains(&record.status)
        {
            return Err(invalid("invalid HTTP record"));
        }
        if let Value::String(raw) = &record.body {
            match parse_json(raw.as_bytes()) {
                Ok(v @ (Value::Object(_) | Value::Array(_))) => record.body = v,
                // Plain text and scalar bodies stay strings.
                Ok(_) | Err(crate::Error::Json(_)) => {}
                Err(e) => return Err(e),
            }
        }
        crate::json::normalize(&mut record.body)?;
    }
    records.retain(|r| !matches!(r.method.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE"));
    Ok(records)
}

fn duplicate(
    name: &str,
    records: &[Mutation],
    method: Option<&str>,
    endpoint: Option<&str>,
) -> Option<Difference> {
    let mut seen = BTreeMap::new();
    for (i, m) in records.iter().enumerate() {
        if !m.committed.unwrap_or((200..300).contains(&m.status))
            || method.is_some_and(|v| !v.eq_ignore_ascii_case(&m.method))
            || endpoint.is_some_and(|v| v != m.path)
        {
            continue;
        }
        let identity = match m.idempotency_key.as_deref().filter(|key| !key.is_empty()) {
            Some(id) => json!({"id":id}),
            None => match m.body.get("op_id") {
                Some(Value::String(id)) if !id.is_empty() => json!({"id":id}),
                Some(Value::Number(id)) => json!({"id":id}),
                _ => json!({"body":m.body}),
            },
        };
        let op = json!({"method":m.method,"path":m.path,"operation":identity});
        if let Some(first) = seen.insert(op.to_string(), i) {
            let mut d = Difference::new("http_duplicate", name).values(json!(first), json!(i));
            d.key = Some(op);
            d.pointer = Some(format!("/{i}"));
            return Some(d);
        }
    }
    None
}

pub(crate) fn at_most_once(
    name: &str,
    path: &Path,
    method: &str,
    endpoint: Option<&str>,
) -> Result<Option<Difference>> {
    Ok(duplicate(name, &mutations(path)?, Some(method), endpoint))
}

pub(crate) fn compare(name: &str, left: &Path, right: &Path) -> Result<Option<Difference>> {
    let (a, b) = (mutations(left)?, mutations(right)?);
    for (i, (x, y)) in a.iter().zip(&b).enumerate() {
        if let Some(mut d) = fields(
            name,
            &format!("/{i}"),
            &serde_json::to_value(x)?,
            &serde_json::to_value(y)?,
            false,
        ) {
            d.kind = "http_changed";
            return Ok(Some(d));
        }
    }
    if a.len() == b.len() {
        return Ok(None);
    }
    if b.len() > a.len()
        && let Some(d) = duplicate(name, &b[..=a.len()], None, None)
        && d.actual
            .as_ref()
            .and_then(Value::as_u64)
            .is_some_and(|i| i >= a.len() as u64)
    {
        return Ok(Some(d));
    }
    let mut d = Difference::new(
        if a.len() > b.len() {
            "missing_mutation"
        } else {
            "extra_mutation"
        },
        name,
    );
    d.pointer = Some(format!("/{}", a.len().min(b.len())));
    d.expected = a.get(b.len()).map(serde_json::to_value).transpose()?;
    d.actual = b.get(a.len()).map(serde_json::to_value).transpose()?;
    Ok(Some(d))
}

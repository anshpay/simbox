use crate::{Result, invalid, world::read};
use roxmltree::Node;
use serde_json::{Map, Value, json};
use std::{io::Cursor, path::Path};

pub(crate) fn supported(name: &str) -> bool {
    matches!(
        Path::new(name).extension().and_then(|s| s.to_str()),
        Some("json" | "toml" | "xml" | "plist")
    )
}

// Both Display and message() can contain input (including unknown keys,
// enum variants and unexpected values). Only publish fixed categories.
pub(crate) fn toml_error(text: &str, err: &toml::de::Error) -> String {
    let message = err.message();
    let category = if message.starts_with("unknown field") {
        "unknown field"
    } else if message.starts_with("missing field") {
        "missing field"
    } else if message.starts_with("unknown variant") {
        "unknown variant"
    } else if message.starts_with("invalid type") {
        "invalid type"
    } else if message.starts_with("duplicate") {
        "duplicate key"
    } else {
        "invalid syntax or value"
    };
    toml_error_at(text, err.span(), category)
}

pub(crate) fn toml_error_at(
    text: &str,
    span: Option<std::ops::Range<usize>>,
    category: &str,
) -> String {
    let Some(prefix) = span.and_then(|span| text.get(..span.start)) else {
        return format!("TOML parse error: {category}");
    };
    let line = prefix.bytes().filter(|&b| b == b'\n').count() + 1;
    let column = prefix
        .rsplit_once('\n')
        .map_or(prefix, |(_, tail)| tail)
        .chars()
        .count()
        + 1;
    format!("TOML parse error at line {line}, column {column}: {category}")
}

pub(crate) fn load(path: &Path) -> Result<Value> {
    let bytes = read(path)?;
    let text = || std::str::from_utf8(&bytes).map_err(|_| invalid("invalid UTF-8"));
    match path.extension().and_then(|s| s.to_str()) {
        Some("json") => {
            let mut value = crate::parse_json(&bytes)?;
            crate::json::normalize(&mut value)?;
            Ok(value)
        }
        Some("toml") => {
            let text = text()?;
            let v = toml::de::DeTable::parse(text).map_err(|e| invalid(toml_error(text, &e)))?;
            toml_value(&toml::de::DeValue::Table(v.into_inner()), true)
        }
        Some("plist") => plist_value(
            plist::Value::from_reader(Cursor::new(&bytes)).map_err(|e| invalid(e.to_string()))?,
            0,
        ),
        Some("xml") => {
            let options = roxmltree::ParsingOptions {
                nodes_limit: 100_000,
                ..Default::default()
            };
            let doc = roxmltree::Document::parse_with_options(text()?, options)
                .map_err(|e| invalid(e.to_string()))?;
            xml(doc.root_element(), 0)
        }
        _ => Err(invalid("expected JSON, TOML, XML or plist")),
    }
}

fn real(v: f64) -> Result<Value> {
    serde_json::Number::from_f64(v)
        .map(Value::Number)
        .ok_or_else(|| invalid("non-finite number"))
}

// Preserve a separate namespace for typed leaves such as $data and $datetime.
// Doubling the leading dollar also disambiguates existing $$data keys.
fn dictionary_key(key: String) -> String {
    if key.starts_with('$') {
        format!("${key}")
    } else {
        key
    }
}

// Read decimal tokens before deserialization can round them through f64.
pub(crate) fn toml_value(value: &toml::de::DeValue<'_>, typed: bool) -> Result<Value> {
    use toml::de::DeValue as T;
    Ok(match value {
        T::Array(a) => Value::Array(
            a.iter()
                .map(|v| toml_value(v.get_ref(), typed))
                .collect::<Result<_>>()?,
        ),
        T::Table(t) => Value::Object(
            t.iter()
                .map(|(k, v)| {
                    let key = k.get_ref().to_string();
                    Ok((
                        if typed { dictionary_key(key) } else { key },
                        toml_value(v.get_ref(), typed)?,
                    ))
                })
                .collect::<Result<_>>()?,
        ),
        T::Float(f) => crate::json::decimal(f.as_str())?,
        T::Integer(i) if i.radix() == 10 => crate::json::decimal(i.as_str())?,
        T::Integer(i) => Value::from(
            i64::from_str_radix(i.as_str(), i.radix())
                .map_err(|_| invalid("integer out of range"))?,
        ),
        T::Datetime(v) => json!({"$datetime":v.to_string()}),
        T::Boolean(b) => Value::Bool(*b),
        T::String(s) => Value::String(s.to_string()),
    })
}

fn plist_value(v: plist::Value, depth: u32) -> Result<Value> {
    use plist::Value as P;
    if depth > 96 {
        return Err(invalid("plist nesting too deep"));
    }
    Ok(match v {
        P::Dictionary(d) => Value::Object(
            d.into_iter()
                .map(|(k, v)| Ok((dictionary_key(k), plist_value(v, depth + 1)?)))
                .collect::<Result<_>>()?,
        ),
        P::Array(a) => Value::Array(
            a.into_iter()
                .map(|v| plist_value(v, depth + 1))
                .collect::<Result<_>>()?,
        ),
        P::Boolean(v) => json!(v),
        P::Integer(i) => {
            if let Some(n) = i.as_signed() {
                json!(n)
            } else {
                json!(i.as_unsigned())
            }
        }
        P::Real(n) => real(n)?,
        P::String(s) => json!(s),
        P::Uid(n) => json!({"$uid":n.get()}),
        P::Data(b) => json!({"$data":hex::encode(b)}),
        P::Date(d) => json!({"$date":d.to_xml_format()}),
        _ => return Err(invalid("invalid plist type")),
    })
}

fn xml_name(ns: Option<&str>, local: &str) -> String {
    ns.map(|s| format!("{{{s}}}{local}"))
        .unwrap_or_else(|| local.to_owned())
}

fn xml(node: Node<'_, '_>, depth: u32) -> Result<Value> {
    if depth > 96 {
        return Err(invalid("XML nesting too deep"));
    }
    let tag = node.tag_name();
    let name = xml_name(tag.namespace(), tag.name());
    let attrs: Map<_, _> = node
        .attributes()
        .filter(|a| depth == 0 || a.name() != "name" || a.namespace().is_some())
        .map(|a| (xml_name(a.namespace(), a.name()), json!(a.value())))
        .collect();
    let mut named = Map::new();
    let mut elements = Map::new();
    let mut children = Vec::new();
    let mixed = node
        .children()
        .any(|child| child.is_text() && !child.text().unwrap_or_default().trim().is_empty());
    for child in node.children() {
        if child.is_text() {
            let text = child.text().unwrap_or_default();
            if !text.trim().is_empty() || name == "string" {
                children.push(json!(text));
            }
        } else if child.is_element() {
            let v = xml(child, depth + 1)?;
            if let Some(key) = child.attribute("name") {
                if named.insert(key.into(), v).is_some() {
                    return Err(invalid("duplicate XML preference key"));
                }
                if mixed {
                    // Preserve the position among text nodes without copying
                    // the subtree already available through /keys/<name>.
                    children.push(json!({"key": key}));
                }
            } else if !mixed && name != "set" {
                // Unnamed XML properties are keyed by element name. Repeated
                // occurrences of a property keep their original sequence.
                let tag = child.tag_name();
                let key = xml_name(tag.namespace(), tag.name());
                if let Value::Array(group) = elements
                    .entry(key)
                    .or_insert_with(|| Value::Array(Vec::new()))
                {
                    group.push(v);
                }
            } else {
                children.push(v);
            }
        }
    }
    if name == "set" && !mixed {
        children.sort_by_cached_key(Value::to_string);
    }
    Ok(Value::Object(Map::from_iter([
        ("tag".into(), Value::String(name)),
        ("attributes".into(), Value::Object(attrs)),
        ("keys".into(), Value::Object(named)),
        ("elements".into(), Value::Object(elements)),
        ("children".into(), Value::Array(children)),
    ])))
}

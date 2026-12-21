//! Require a one-to-one mapping from wire object members to decoded fields.
use crate::{Result, invalid};
use serde_json::Value;

fn members(value: &Value) -> usize {
    match value {
        Value::Object(map) => map.len() + map.values().map(members).sum::<usize>(),
        Value::Array(items) => items.iter().map(members).sum(),
        _ => 0,
    }
}

/// Decode a JSON document without accepting duplicate (including escaped)
/// member names. This also prevents objects masquerading as serde_json's
/// private arbitrary-precision number representation.
pub fn parse_json(input: &[u8]) -> Result<Value> {
    // In valid JSON each colon outside a string introduces exactly one
    // object member. Count before decoding because Value overwrites duplicate
    // keys. Let serde_json handle all syntax, escapes and depth validation.
    let (mut quoted, mut escaped) = (false, false);
    let (mut fields, mut items) = (0, 0);
    for &byte in input {
        match byte {
            _ if escaped => escaped = false,
            b'\\' if quoted => escaped = true,
            b'"' => quoted = !quoted,
            b':' if !quoted => fields += 1,
            b'[' | b'{' | b',' if !quoted => items += 1,
            _ => {}
        }
    }
    // Bound allocation even for tiny values like a multi-million element
    // array of zeroes that still fits under the structured file byte limit.
    if items > 250_000 {
        return Err(invalid("JSON exceeds 250000 containers and separators"));
    }
    let value = serde_json::from_slice(input)?;
    if fields != members(&value) {
        return Err(invalid("duplicate or reserved JSON key"));
    }
    Ok(value)
}

// Only normalize semantic inputs. Replay traces and protocol fields retain their wire types.
pub(crate) fn normalize(value: &mut Value) -> Result<()> {
    match value {
        Value::Number(n) => *value = decimal(n.as_str())?,
        Value::Array(a) => a.iter_mut().try_for_each(normalize)?,
        Value::Object(o) => o.values_mut().try_for_each(normalize)?,
        _ => {}
    }
    Ok(())
}

/// Convert validated JSON/TOML digits to a unique coefficient and exponent.
/// Keep ordinary integers readable and never expand an unbounded exponent.
pub(crate) fn decimal(raw: &str) -> Result<Value> {
    let sign = if raw.starts_with('-') { "-" } else { "" };
    let raw = raw.trim_start_matches(['+', '-']);
    let (mantissa, power) = raw.split_once(['e', 'E']).unwrap_or((raw, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let significant = digits.trim_start_matches('0');
    if significant.is_empty() {
        return Ok(Value::from(0));
    }
    let coefficient = significant.trim_end_matches('0');
    let shift = (significant.len() - coefficient.len()) as i128 - fraction.len() as i128;
    let exponent = power
        .parse::<i128>()
        .ok()
        .and_then(|p| p.checked_add(shift))
        .ok_or_else(|| invalid("decimal exponent out of range"))?;
    let repr = if (0..=18).contains(&exponent) {
        format!("{sign}{coefficient}{}", "0".repeat(exponent as usize))
    } else {
        format!("{sign}{coefficient}e{exponent}")
    };
    Ok(Value::Number(
        repr.parse()
            .map_err(|_| invalid("invalid or non-finite number"))?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_escapes_nested_scopes_and_large_numbers() -> Result<()> {
        let v = serde_json::json!([{"a:":"\\\":,{["},{"a:":{"a:":"\\"}}]);
        assert_eq!(parse_json(&serde_json::to_vec(&v)?)?, v);
        let number = "987654321098765432109876543210";
        assert_eq!(parse_json(number.as_bytes())?.to_string(), number);
        assert!(parse_json(br#"{"$serde_json::private::Number":"1"}"#).is_err());
        Ok(())
    }

    #[test]
    fn bounds_large_arrays_before_allocation() {
        let array = format!("[{}0]", "0,".repeat(250_000));
        assert!(matches!(
            parse_json(array.as_bytes()),
            Err(crate::Error::Invalid(_))
        ));
    }
}

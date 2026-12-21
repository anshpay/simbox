use serde_json::Value;
use std::io::{self, BufRead};

pub fn reply(output: &mut impl BufRead) -> io::Result<Value> {
    let mut line = String::new();
    output.read_line(&mut line)?;
    Ok(serde_json::from_str(&line)?)
}

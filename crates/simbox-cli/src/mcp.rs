//! MCP stdio framing: one bounded JSON-RPC message per line, no stdout logging.
use super::{Action, Rule};
use serde::Deserialize;
use serde_json::{Value, json};
use simbox_verify::{Error, session::Session};
use std::io::{self, BufRead, Read, Write};

const MAX_LINE: u64 = 1024 * 1024;
const VERSION: &str = "2025-11-25";

fn tools() -> Value {
    let string = json!({"type":"string","minLength":1});
    let pin = json!({"type":"string","pattern":"^[0-9a-f]{64}$","description":"Trusted digest. Defaults to SPEC.sha256"});
    let backend = json!({"type":"string","enum":["android","linux-x86sim","mac-native"]});
    let step = json!({"type":"string","enum":["preflight","dev-run","build","test","xctest","kmp-link","xcode-asset","sign","archive","release","verify","sweep","boot"]});
    let steps = json!({"type":"array","items":step});
    let policy = json!({"type":"object","additionalProperties":false,
        "properties":{"deny":steps,"require_apple_hardware_for":steps}});
    let identity = json!({"type":"object","description":"Exact identity object from driver_devices, including transport_id on Android.",
        "required":["kind"],"properties":{"kind":{"enum":["android","x86_sim","core_simulator"]}}});
    let argv = json!({"type":"array","items":{"type":"string"},"minItems":1});
    let tool = |name: &str, description: &str, properties: Value, required: &[&str]| {
        json!({
            "name":name,"description":description,"inputSchema":{
                "type":"object","properties":properties,"required":required,"additionalProperties":false
            }
        })
    };
    json!([
        tool(
            "simbox_discover",
            "Probe local mobile drivers and list available tools and limits.",
            json!({}),
            &[]
        ),
        tool(
            "world_snap",
            "Capture a quiescent directory.",
            json!({"world":string,"epoch_ms":{"type":"integer"}}),
            &["world"]
        ),
        tool(
            "world_fork",
            "Create a persistent writable fork.",
            json!({"digest":{"type":"string","pattern":"^[a-f0-9]{64}$"},"label":string}),
            &["digest", "label"]
        ),
        tool(
            "fault_arm",
            "Start one live HTTP recording proxy for this session. The default fault drops the first POST response.",
            json!({
                "upstream":string,"path_prefix":string,"method":string,"count":{"type":"integer","minimum":1},
                "seed":{"type":"integer","minimum":0},"epoch_ms":{"type":"integer"},"fault":{"const":"drop_after_commit","type":"string"}
            }),
            &["upstream"]
        ),
        tool(
            "clock_advance",
            "Advance the logical HTTP clock if the expected time still matches.",
            json!({"expected_ms":{"type":"integer"},"millis":{"type":"integer","minimum":1}}),
            &["expected_ms", "millis"]
        ),
        tool(
            "fault_events",
            "Read HTTP observations after a cursor.",
            json!({"cursor":{"type":"integer","minimum":0}}),
            &[]
        ),
        tool(
            "fault_replay",
            "Switch to offline cassette replay and return the new endpoint.",
            json!({}),
            &[]
        ),
        tool(
            "fault_stop",
            "Stop and release the current proxy.",
            json!({}),
            &[]
        ),
        tool(
            "simbox_diff",
            "Find the first semantic difference between two directories.",
            json!({"world_a":string,"world_b":string}),
            &["world_a", "world_b"]
        ),
        tool(
            "simbox_verify",
            "Check a pinned .simspec. Provide before for preservation.",
            json!({"world":string,"before":string,"spec":string,"spec_sha256":pin}),
            &["spec", "world"]
        ),
        tool(
            "simbox_equiv",
            "Execute two trusted local argv arrays in separate copies and compare.",
            json!({"from":string,"old":argv,"new":argv,"spec":string,"spec_sha256":pin,"seed":{"type":"integer","minimum":0}}),
            &["from", "old", "new"]
        ),
        tool(
            "simbox_shrink",
            "Replay trusted argv with JSON trace on stdin. Exit 1 with failure_id to reproduce.",
            json!({"trace":string,"cmd":argv,"retries":{"type":"integer","minimum":1,"maximum":10}}),
            &["trace", "cmd"]
        ),
        tool(
            "simbox_bisect",
            "Verify an ordered history and recheck the boundary.",
            json!({"history":string,"spec":string,"spec_sha256":pin}),
            &["history", "spec"]
        ),
        tool(
            "driver_route",
            "Check step admission without execution. Optionally restrict the backend or tighten policy.",
            json!({"step":step,"backend":backend,"policy":policy}),
            &["step"]
        ),
        tool(
            "driver_devices",
            "List device identities for one admitted mobile driver.",
            json!({"backend":backend}),
            &["backend"]
        ),
        tool(
            "driver_capture",
            "Quiesce an app and capture its state or an Android Quick Boot checkpoint.",
            json!({"identity":identity,"bundle_id":string,"epoch_ms":{"type":"integer"},"device_snapshot_tag":string,"policy":policy}),
            &["identity", "bundle_id"]
        ),
        tool(
            "driver_restore",
            "Replace app data from a verified snapshot. Stop x86sim before restore. Android and CoreSimulator must be running.",
            json!({"identity":identity,"bundle_id":string,"snapshot_digest":{"type":"string","pattern":"^[0-9a-f]{64}$"},"strict_permissions":{"type":"boolean"},"policy":policy}),
            &["identity", "bundle_id", "snapshot_digest"]
        ),
        tool(
            "driver_teardown",
            "Stop the exact running device without deleting it.",
            json!({"identity":identity,"policy":policy}),
            &["identity"]
        ),
        tool(
            "driver_reconcile",
            "Resolve a recovering device lease only after observing all effects cleared.",
            json!({"identity":identity}),
            &["identity"]
        )
    ])
}

fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn content(value: Value, is_error: bool) -> Value {
    json!({"content":[{"type":"text","text":value.to_string()}],"structuredContent":value,"isError":is_error})
}

#[derive(Default)]
struct Client {
    initialized: bool,
    ready: bool,
    session: Option<Session>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Advance {
    expected_ms: i64,
    millis: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Events {
    #[serde(default)]
    cursor: u64,
}

fn parse<T: serde::de::DeserializeOwned>(args: Value) -> Result<T, String> {
    serde_json::from_value(args).map_err(|e| e.to_string())
}

impl Client {
    fn active(&mut self) -> simbox_verify::Result<&mut Session> {
        self.session
            .as_mut()
            .ok_or_else(|| Error::Invalid("arm a proxy first".into()))
    }

    fn arm(&mut self, rule: simbox_verify::session::Rule) -> simbox_verify::Result<Value> {
        if self.session.is_some() {
            return Err(Error::Invalid("stop the active proxy first".into()));
        }
        let session = Session::arm(rule)?;
        let endpoint = session.endpoint()?;
        self.session = Some(session);
        Ok(json!(endpoint))
    }

    fn call(&mut self, params: &Value) -> Result<Value, String> {
        let name = params["name"].as_str().ok_or("expected tool name")?;
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        if !args.is_object() {
            return Err("arguments must be an object".into());
        }
        if name == "simbox_discover" {
            if args != json!({}) {
                return Err("discover takes no arguments".into());
            }
            let all = tools();
            let names = all
                .as_array()
                .into_iter()
                .flatten()
                .map(|t| &t["name"])
                .collect::<Vec<_>>();
            return Ok(content(
                json!({"tools":names,"drivers":simbox_verify::session::drivers::Drivers::local().probe(),"version":env!("CARGO_PKG_VERSION"),"max_request_bytes":MAX_LINE,"command_timeout_seconds":30,"execution":"trusted local argv"}),
                false,
            ));
        }
        // Malformed arguments return a JSON-RPC error. Once a tool runs, its
        // execution outcome belongs in the MCP result, including session errors.
        let outcome = match name {
            "fault_arm" => {
                let rule: Rule = parse(args)?;
                if rule.count == 0 || rule.method.is_empty() || rule.path_prefix.is_empty() {
                    return Err(
                        "expected a positive count and non-empty method and path_prefix".into(),
                    );
                }
                match self.arm(rule.checked().map_err(|e| e.to_string())?) {
                    // World validates upstream addresses and rule fields.
                    Err(Error::Io(e)) if e.kind() == io::ErrorKind::InvalidInput => {
                        return Err(e.to_string());
                    }
                    result => result,
                }
            }
            "clock_advance" => {
                let a: Advance = parse(args)?;
                if a.millis == 0 {
                    return Err("millis must be positive".into());
                }
                self.active()
                    .and_then(|s| s.advance(a.millis, a.expected_ms))
                    .map(|epoch_ms| json!({"epoch_ms":epoch_ms}))
            }
            "fault_events" => {
                let e: Events = parse(args)?;
                self.active()
                    .and_then(|s| s.events(e.cursor))
                    .map(|events| json!({"events":events}))
            }
            "fault_replay" if args == json!({}) => self
                .active()
                .and_then(Session::replay)
                .map(|endpoint| json!(endpoint)),
            "fault_stop" if args == json!({}) => {
                Ok(json!({"stopped":self.session.take().is_some()}))
            }
            "driver_route" | "driver_devices" | "driver_capture" | "driver_restore"
            | "driver_teardown" | "driver_reconcile" => {
                let verb = name.trim_start_matches("driver_");
                let command: super::driver::Driver = parse(json!({(verb):args}))?;
                command.execute().map(|report| report.data)
            }
            "world_snap" | "world_fork" | "simbox_verify" | "simbox_diff" | "simbox_equiv"
            | "simbox_shrink" | "simbox_bisect" => {
                let verb = name.strip_prefix("simbox_").unwrap_or(name);
                let action: Action = parse(json!({(verb):args}))?;
                action.execute().map(|report| report.data)
            }
            _ => return Err("unknown tool or invalid arguments".into()),
        };
        Ok(match outcome {
            Ok(data) => content(data, false),
            Err(Error::Driver(e)) => content(super::driver::failure(&e).1, true),
            Err(e) => content(
                json!({"ok":false,"type":"verification","error":e.to_string()}),
                true,
            ),
        })
    }

    fn respond(&mut self, req: Value) -> Option<Value> {
        let Some(method) = req["method"].as_str() else {
            return Some(error(&Value::Null, -32600, "Invalid Request"));
        };
        let id = &req["id"];
        if req["jsonrpc"] != "2.0"
            || (req.get("id").is_some() && !(id.is_string() || id.is_i64() || id.is_u64()))
        {
            return Some(error(&Value::Null, -32600, "Invalid Request"));
        }
        // Notifications never trigger commands, including malformed tools/call.
        if req.get("id").is_none() {
            if method == "notifications/initialized" && self.initialized {
                self.ready = true;
            }
            return None;
        }
        if req.get("params").is_some_and(|p| !p.is_object()) {
            return Some(error(id, -32602, "Invalid params"));
        }
        let params = &req["params"];
        let result = match method {
            "initialize" => {
                if self.initialized {
                    return Some(error(id, -32600, "Already initialized"));
                }
                self.initialized = true;
                let version = match params["protocolVersion"].as_str() {
                    Some(v @ ("2024-11-05" | "2025-03-26" | "2025-06-18")) => v,
                    _ => VERSION,
                };
                json!({"protocolVersion":version,"capabilities":{"tools":{"listChanged":false}},
                "serverInfo":{"name":"simbox","version":env!("CARGO_PKG_VERSION")}})
            }
            "ping" => json!({}),
            "tools/list" | "tools/call" if !self.ready => {
                return Some(error(id, -32600, "Initialize the MCP session first"));
            }
            "tools/list" => json!({"tools":tools()}),
            "tools/call" => match self.call(params) {
                Ok(v) => v,
                Err(e) => return Some(error(id, -32602, &e)),
            },
            _ => return Some(error(id, -32601, "Method not found")),
        };
        Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
    }
}

pub fn serve() -> io::Result<()> {
    let mut client = Client::default();
    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let mut line = Vec::new();
    loop {
        line.clear();
        let n = input
            .by_ref()
            .take(MAX_LINE + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        let reply = if n as u64 > MAX_LINE {
            if !line.ends_with(b"\n") {
                input.skip_until(b'\n')?;
            }
            Some(error(&Value::Null, -32600, "Request exceeds 1 MiB"))
        } else {
            match simbox_verify::parse_json(&line) {
                Ok(req) => client.respond(req),
                Err(simbox_verify::Error::Invalid(message)) => {
                    Some(error(&Value::Null, -32600, &message))
                }
                Err(_) => Some(error(&Value::Null, -32700, "Parse error")),
            }
        };
        if let Some(reply) = reply {
            serde_json::to_writer(&mut output, &reply)?;
            output.write_all(b"\n")?;
            output.flush()?;
        }
    }
}

//! MCP stdio framing: one bounded JSON-RPC message per line, no stdout logging.
use super::{Action, Rule};
use serde::Deserialize;
use serde_json::{Value, json};
use simbox_verify::{Error, session::Session};
use std::{io, path::Path};

mod stdio;
pub use stdio::serve;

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
    let segment = json!({"type":"string","maxLength":128,"pattern":"^[A-Za-z0-9][A-Za-z0-9_.-]*$","not":{"pattern":"[.][.]"}});
    let uuid =
        json!({"type":"string","pattern":"^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$"});
    let identity = json!({
        "type":"object","description":"Exact identity object from driver_devices. Preserve transport_id when available.",
        "oneOf":[
            {"type":"object","additionalProperties":false,
                "required":["kind","avd_name","serial"],
                "properties":{"kind":{"const":"android"},"avd_name":segment,
                    "serial":{"type":"string","pattern":"^emulator-[0-9]+$"},
                    "transport_id":{"type":["string","null"],"pattern":"^[0-9]+$"}}},
            {"type":"object","additionalProperties":false,
                "required":["kind","device_name","uuid","device_dir"],
                "properties":{"kind":{"const":"x86_sim"},"device_name":segment,"uuid":uuid,
                    "device_dir":{"type":"string","pattern":"^/","description":"Absolute device directory without parent components."}}},
            {"type":"object","additionalProperties":false,
                "required":["kind","device_name","udid"],
                "properties":{"kind":{"const":"core_simulator"},"device_name":segment,"udid":uuid}}
        ]
    });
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
            "Replace app data from a verified snapshot. Android and CoreSimulator must be running. Not supported on real x86Sim simulators yet.",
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

// Admission errors obey the same ID and notification rules as normal dispatch.
fn envelope(req: &Value) -> Result<&str, Value> {
    let invalid = || error(&Value::Null, -32600, "Invalid Request");
    let method = req["method"].as_str().ok_or_else(invalid)?;
    if req["jsonrpc"] != "2.0"
        || req
            .get("id")
            .is_some_and(|id| !(id.is_string() || id.is_i64() || id.is_u64()))
    {
        return Err(invalid());
    }
    if let Some(id) = req.get("id")
        && req.get("params").is_some_and(|p| !p.is_object())
    {
        return Err(error(id, -32602, "Invalid params"));
    }
    Ok(method)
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

// Validate every supplied path before opening even the first input. Keep
// path refusals in the tool result, as for world_snap.
fn validate_paths(args: &Value) -> simbox_verify::Result<()> {
    for key in [
        "world", "label", "world_a", "world_b", "before", "spec", "from", "trace", "history",
    ] {
        if let Some(path) = args[key].as_str() {
            simbox_verify::check_path(Path::new(path))?;
        }
    }
    // The CLI also accepts a sealed path. The MCP world_fork schema only
    // permits a digest, so reject path-like values before store resolution.
    if let Some(id) = args["digest"].as_str()
        && id
            .parse::<simbox_verify::session::drivers::Sha256Digest>()
            .is_err()
    {
        return Err(Error::Invalid(
            "expected a lowercase SHA-256 snapshot digest".into(),
        ));
    }
    if let Some(path) = args["identity"]["device_dir"].as_str() {
        simbox_verify::check_path(Path::new(path))?;
    }
    // Equivalence hashes file arguments as well as the executable. Shrink
    // resolves only the executable and passes the remaining argv literally.
    for key in ["old", "new"] {
        if let Some(argv) = args[key].as_array() {
            for path in argv.iter().filter_map(Value::as_str) {
                simbox_verify::check_path(Path::new(path))?;
            }
        }
    }
    if let Some(program) = args["cmd"][0].as_str() {
        simbox_verify::check_path(Path::new(program))?;
    }
    Ok(())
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
                validate_paths(&args)
                    .and_then(|()| command.execute())
                    .map(|report| report.data)
            }
            "world_snap" | "world_fork" | "simbox_verify" | "simbox_diff" | "simbox_equiv"
            | "simbox_shrink" | "simbox_bisect" => {
                let verb = name.strip_prefix("simbox_").unwrap_or(name);
                let action: Action = parse(json!({(verb):args}))?;
                if let Action::Shrink { cmd, retries, .. } = &action
                    && (!(1..=10).contains(retries)
                        || cmd.first().is_none_or(|s| s.trim().is_empty()))
                {
                    return Err("expected a non-empty command and retries in 1..=10".into());
                }
                validate_paths(&args)
                    .and_then(|()| action.execute())
                    .map(|report| report.data)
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
        let method = match envelope(&req) {
            Ok(method) => method,
            Err(reply) => return Some(reply),
        };
        let id = &req["id"];
        // Notifications never trigger commands, including malformed tools/call.
        if req.get("id").is_none() {
            if method == "notifications/initialized" && self.initialized {
                self.ready = true;
            }
            return None;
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
